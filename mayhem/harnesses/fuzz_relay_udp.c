// libFuzzer harness: the relay's live UDP path (pb_relay.c) — datagrams from local applications arriving on the relay's UDP
// port (udp_recv_client, flow lookup, session table sess_new/sess_find, PROXY / DIRECT / BLOCK / DECIDE handling), the
// SOCKS5 UDP ASSOCIATE set-up, the SOCKS5 UDP header written upstream (socks5_header) and the proxy's UDP replies parsed on
// the way back (udp_recv_upstream), including the DNS tap for port-53 flows (pb_core_dns_observe -> pb_dns_observe).
// Modelled on upstream's root-free Linux/src/tests/relay_test.c: a fake core (flow table + proxies) and an in-process
// SOCKS5 proxy on loopback. The kernel redirect is simulated the way that test does it: the "flow address" is the loopback
// address the application sends to (127.1.2.x), which the relay reads from IP_PKTINFO.
//
// Input: a list of records.  byte0 bit7 = 0: an application datagram — bits 4-6 pick the flow, bits 0-1 the client socket,
// byte1 = length, then the payload.  byte0 bit7 = 1: the next raw datagram the fake proxy sends back to the relay in reply
// (byte1 = length, then the bytes — the SOCKS5 UDP header is the input's to forge). Replies the input does not supply are
// well-formed echoes.
//
// Per input the relay is started and stopped (pb_relay_stop closes every session and thread), the DNS table is cleared and
// the reply queue reset, so each result depends only on that input. Kept across inputs: the fake proxy's listener (stateless
// between connections) and the immutable flow/proxy tables.
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
#include "pb_internal.h"
#include "pb_dns.h"

#define NFLOWS 6
static struct { uint32_t ip_be; struct pb_orig o; } g_flows[NFLOWS];
static struct pb_proxy g_px[3];
static uint16_t g_px_port, g_tport, g_uport;

// ---- fake core ----
int  pb_core_take_tcp_orig(uint32_t ip, uint16_t port, struct pb_orig *out) { (void)ip; (void)port; (void)out; return -1; }
int  pb_core_get_udp_flow(uint32_t ip, struct pb_orig *out)
{
    for (int i = 0; i < NFLOWS; i++) if (g_flows[i].ip_be == ip) { *out = g_flows[i].o; return 0; }
    return -1;
}
int  pb_core_name_for(const struct pb_orig *o, char *out, size_t n) { (void)o; if (n) out[0] = 0; return -1; }
int  pb_core_is_proxy_process(uint32_t pid, uint32_t id) { (void)pid; (void)id; return 0; }
int  pb_core_udp_sender_ok(const struct pb_orig *o, uint16_t p) { (void)o; (void)p; return 1; }
void pb_core_decide(const struct pb_orig *o, struct pb_decision *out)
{
    memset(out, 0, sizeof *out);
    out->action = (o->port & 1) ? PB_ACT_PROXY : PB_ACT_DIRECT;
    out->proxy_id = 1;
}
int  pb_core_get_proxy(uint32_t id, struct pb_proxy *out)
{
    if (id == 0) id = 1;
    if (id > 2) return -1;
    *out = g_px[id];
    return 0;
}
int  pb_core_get_route(uint32_t id, struct pb_proxy hops[PB_MAX_HOPS]) { return pb_core_get_proxy(id, &hops[0]) == 0 ? 1 : -1; }
void pb_core_route_desc(const struct pb_proxy *hops, int n, char *out, size_t size) { snprintf(out, size, "%s, %d hops", hops[0].name, n); }
void pb_core_log(const char *fmt, ...) { (void)fmt; }
void pb_core_flow_event(const struct pb_orig *o, int action) { (void)o; (void)action; }
void pb_core_dns_observe(const uint8_t *m, size_t len) { struct pb_dns_result r; pb_dns_observe(m, len, &r); }

// ---- the per-input reply queue of the fake proxy ----
#define MAXQ 64
static pthread_mutex_t g_qmu = PTHREAD_MUTEX_INITIALIZER;
static struct { const uint8_t *p; size_t n; } g_q[MAXQ];
static int g_qn, g_qi;

static int rd_full(int fd, void *b, size_t n)
{
    for (size_t o = 0; o < n; ) { ssize_t r = recv(fd, (char *)b + o, n - o, 0); if (r <= 0) return -1; o += (size_t)r; }
    return 0;
}

// One SOCKS5 control connection from the relay: no-auth greeting, then UDP ASSOCIATE, then the UDP relay until it closes.
static void *socks_conn(void *arg)
{
    int fd = (int)(intptr_t)arg;
    uint8_t h[2], m[256], rq[4], addr[256], pt[2];
    if (rd_full(fd, h, 2) || h[0] != 5 || rd_full(fd, m, h[1])) goto out;
    uint8_t sel[2] = { 5, 0 };
    if (send(fd, sel, 2, MSG_NOSIGNAL) != 2) goto out;
    if (rd_full(fd, rq, 4)) goto out;
    if (rq[3] == 1) { if (rd_full(fd, addr, 4)) goto out; }
    else if (rq[3] == 4) { if (rd_full(fd, addr, 16)) goto out; }
    else if (rq[3] == 3) { uint8_t l; if (rd_full(fd, &l, 1) || rd_full(fd, addr, l)) goto out; }
    else goto out;
    if (rd_full(fd, pt, 2) || rq[1] != 3) goto out;
    int u = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    socklen_t al = sizeof a;
    if (u < 0 || bind(u, (struct sockaddr *)&a, sizeof a) || getsockname(u, (struct sockaddr *)&a, &al)) { if (u >= 0) close(u); goto out; }
    uint8_t rep[10] = { 5, 0, 0, 1, 127, 0, 0, 1, (uint8_t)(ntohs(a.sin_port) >> 8), (uint8_t)ntohs(a.sin_port) };
    if (send(fd, rep, 10, MSG_NOSIGNAL) != 10) { close(u); goto out; }
    for (;;) {
        struct pollfd p[2] = { { fd, POLLIN, 0 }, { u, POLLIN, 0 } };
        if (poll(p, 2, -1) < 0) break;
        if (p[0].revents) { char b[64]; if (recv(fd, b, sizeof b, 0) <= 0) break; }
        if (p[1].revents & POLLIN) {
            static __thread uint8_t b[70000], o[70020];
            struct sockaddr_in from;
            socklen_t fl = sizeof from;
            ssize_t n = recvfrom(u, b, sizeof b, 0, (struct sockaddr *)&from, &fl);
            if (n < 1) continue;
            const uint8_t *rp = NULL; size_t rn = 0;
            pthread_mutex_lock(&g_qmu);
            if (g_qi < g_qn) { rn = g_q[g_qi].n; memcpy(o, g_q[g_qi].p, rn); rp = o; g_qi++; }
            pthread_mutex_unlock(&g_qmu);
            if (!rp) {                       // well-formed echo: same header, same payload
                if (n < 10) continue;
                memcpy(o, b, (size_t)n); rn = (size_t)n; rp = o;
            }
            sendto(u, rp, rn, 0, (struct sockaddr *)&from, sizeof from);
        }
    }
    close(u);
out:
    close(fd);
    return NULL;
}

static void *socks_server(void *arg)
{
    int lfd = (int)(intptr_t)arg;
    for (;;) {
        int c = accept(lfd, NULL, NULL);
        if (c < 0) continue;
        pthread_t t;
        if (pthread_create(&t, NULL, socks_conn, (void *)(intptr_t)c)) { close(c); continue; }
        pthread_detach(t);
    }
    return NULL;
}

static uint16_t free_port(int type)
{
    int fd = socket(AF_INET, type, 0);
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    socklen_t al = sizeof a;
    bind(fd, (struct sockaddr *)&a, sizeof a);
    getsockname(fd, (struct sockaddr *)&a, &al);
    close(fd);
    return ntohs(a.sin_port);
}

static void set_flow(int i, const char *flow_ip, uint16_t dport, int action, uint32_t px)
{
    struct in_addr f, d;
    inet_pton(AF_INET, flow_ip, &f);
    inet_pton(AF_INET, "127.0.0.1", &d);
    g_flows[i].ip_be = f.s_addr;
    struct pb_orig *o = &g_flows[i].o;
    memset(o, 0, sizeof *o);
    memset(o->addr + 10, 0xff, 2);
    memcpy(o->addr + 12, &d, 4);
    o->port = dport; o->family = AF_INET; o->proto = IPPROTO_UDP; o->action = (uint8_t)action; o->proxy_id = (uint16_t)px;
    o->pid = 4242;
}

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    (void)argc; (void)argv;
    signal(SIGPIPE, SIG_IGN);
    int lfd = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    socklen_t al = sizeof a;
    if (lfd < 0 || bind(lfd, (struct sockaddr *)&a, sizeof a) || listen(lfd, 64) || getsockname(lfd, (struct sockaddr *)&a, &al)) {
        perror("fuzz_relay_udp: fake proxy listener");
        abort();
    }
    g_px_port = ntohs(a.sin_port);
    pthread_t t;
    if (pthread_create(&t, NULL, socks_server, (void *)(intptr_t)lfd)) abort();
    pthread_detach(t);

    g_px[1].id = 1; g_px[1].type = PROXY_TYPE_SOCKS5; snprintf(g_px[1].name, 64, "s5");
    snprintf(g_px[1].host, 256, "127.0.0.1"); g_px[1].port = g_px_port;
    g_px[2].id = 2; g_px[2].type = PROXY_TYPE_HTTP; snprintf(g_px[2].name, 64, "http");
    snprintf(g_px[2].host, 256, "127.0.0.1"); g_px[2].port = g_px_port;

    set_flow(0, "127.1.2.1", 9999, PB_ACT_PROXY, 1);
    set_flow(1, "127.1.2.2", 53, PB_ACT_PROXY, 1);      // DNS tap
    set_flow(2, "127.1.2.3", 9, PB_ACT_DIRECT, 0);
    set_flow(3, "127.1.2.4", 9999, PB_ACT_BLOCK, 0);
    set_flow(4, "127.1.2.5", 9999, PB_ACT_DECIDE, 0);   // decided PROXY (odd port)
    set_flow(5, "127.1.2.6", 9999, PB_ACT_PROXY, 2);    // UDP via an HTTP proxy: dropped

    g_tport = free_port(SOCK_STREAM);
    g_uport = free_port(SOCK_DGRAM);
    return 0;
}

#define NCLI 4

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size > 16384) return -1;   // at most a few hundred datagrams of <=255 bytes
    struct pb_relay_cfg cfg = { g_tport, g_uport, 64, 30, 30, 5 };
    if (pb_relay_start(&cfg) != 0) return 0;

    // the proxy's replies for this input
    pthread_mutex_lock(&g_qmu);
    g_qn = g_qi = 0;
    for (size_t off = 0; off + 2 <= size; ) {
        uint8_t b0 = data[off], n = data[off + 1];
        size_t avail = size - off - 2, len = n < avail ? n : avail;
        if ((b0 & 0x80) && g_qn < MAXQ) { g_q[g_qn].p = data + off + 2; g_q[g_qn].n = len; g_qn++; }
        off += 2 + len;
    }
    pthread_mutex_unlock(&g_qmu);

    int cli[NCLI];
    for (int i = 0; i < NCLI; i++) {
        cli[i] = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK, 0);
        struct sockaddr_in a = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
        bind(cli[i], (struct sockaddr *)&a, sizeof a);
    }
    for (size_t off = 0; off + 2 <= size; ) {
        uint8_t b0 = data[off], n = data[off + 1];
        size_t avail = size - off - 2, len = n < avail ? n : avail;
        if (!(b0 & 0x80)) {
            int fl = ((b0 >> 4) & 7) % NFLOWS, c = b0 & (NCLI - 1);
            struct sockaddr_in to = { .sin_family = AF_INET, .sin_port = htons(g_uport), .sin_addr.s_addr = g_flows[fl].ip_be };
            sendto(cli[c], data + off + 2, len, 0, (struct sockaddr *)&to, sizeof to);
        }
        off += 2 + len;
    }
    // Read what comes back until the clients go quiet, so replies traverse the relay before it is stopped.
    for (int quiet = 0; quiet < 2; ) {
        struct pollfd p[NCLI];
        for (int i = 0; i < NCLI; i++) p[i] = (struct pollfd){ cli[i], POLLIN, 0 };
        int r = poll(p, NCLI, 30);
        if (r <= 0) { quiet++; continue; }
        quiet = 0;
        for (int i = 0; i < NCLI; i++)
            if (p[i].revents & POLLIN) { uint8_t b[70000]; while (recv(cli[i], b, sizeof b, 0) > 0) {} }
    }
    for (int i = 0; i < NCLI; i++) close(cli[i]);
    pb_relay_stop();
    pb_dns_clear();
    return 0;
}
