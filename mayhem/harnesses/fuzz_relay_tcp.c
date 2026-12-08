// libFuzzer harness: the relay's live TCP path (pb_relay.c) — a redirected application connection accepted on the relay's
// TCP port (acceptor, tcp_job_run), the proxy handshake in the data path (proxy_connect_to: SOCKS5 / HTTP CONNECT, with or
// without credentials), the bytes the proxy sent past its handshake (conn_handoff), the pump in both directions, and for
// port-53 destinations the DNS-over-TCP tap (dns_pump_up -> pb_core_dns_observe -> pb_dns_observe).
// Modelled on upstream's root-free Linux/src/tests/relay_test.c: a fake core keyed by the client's source address (what the
// kernel's redirect would record) and an in-process "proxy" on loopback.
//
// Input: byte0 = options (bit0 SOCKS5/HTTP, bit1 credentials, bit2 destination port 53/80, bits3-4 the flow's action:
// PROXY, PROXY, DECIDE, BLOCK), byte1 = how many of the remaining bytes the proxy sends (its replies + whatever follows);
// the rest is what the application sends through the relay. Both sides then half-close and read to the end.
// Per input the relay is started and stopped and the DNS table cleared, so each result depends only on that input. Kept
// across inputs: the fake proxy's listener.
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

static struct pb_proxy g_px[3];
static uint16_t g_px_port, g_tport, g_uport;
static pthread_mutex_t g_mu = PTHREAD_MUTEX_INITIALIZER;
static struct { bool used; uint32_t ip_be; uint16_t port; struct pb_orig o; } g_slot;
static uint8_t g_reply[256];
static size_t g_replyn;

// ---- fake core ----
int  pb_core_take_tcp_orig(uint32_t ip, uint16_t port, struct pb_orig *out)
{
    int rc = -1;
    pthread_mutex_lock(&g_mu);
    if (g_slot.used && g_slot.ip_be == ip && g_slot.port == port) { *out = g_slot.o; g_slot.used = false; rc = 0; }
    pthread_mutex_unlock(&g_mu);
    return rc;
}
int  pb_core_get_udp_flow(uint32_t ip, struct pb_orig *out) { (void)ip; (void)out; return -1; }
int  pb_core_name_for(const struct pb_orig *o, char *out, size_t n) { (void)o; snprintf(out, n, "example.com"); return 0; }
int  pb_core_is_proxy_process(uint32_t pid, uint32_t id) { (void)pid; (void)id; return 0; }
int  pb_core_udp_sender_ok(const struct pb_orig *o, uint16_t p) { (void)o; (void)p; return 1; }
void pb_core_decide(const struct pb_orig *o, struct pb_decision *out)
{
    memset(out, 0, sizeof *out);
    out->action = PB_ACT_PROXY;
    out->proxy_id = o->pid & 1 ? 2 : 1;
}
int  pb_core_get_proxy(uint32_t id, struct pb_proxy *out)
{
    if (id == 0) id = 1;
    if (id > 2) return -1;
    pthread_mutex_lock(&g_mu);
    *out = g_px[id];
    pthread_mutex_unlock(&g_mu);
    return 0;
}
int  pb_core_get_route(uint32_t id, struct pb_proxy hops[PB_MAX_HOPS]) { return pb_core_get_proxy(id, &hops[0]) == 0 ? 1 : -1; }
void pb_core_route_desc(const struct pb_proxy *hops, int n, char *out, size_t size) { snprintf(out, size, "%s, %d hops", hops[0].name, n); }
void pb_core_log(const char *fmt, ...) { (void)fmt; }
void pb_core_flow_event(const struct pb_orig *o, int action) { (void)o; (void)action; }
void pb_core_dns_observe(const uint8_t *m, size_t len) { struct pb_dns_result r; pb_dns_observe(m, len, &r); }

// One connection from the relay: send this input's proxy bytes, half-close, read until the relay hangs up.
static void *proxy_conn(void *arg)
{
    int fd = (int)(intptr_t)arg;
    uint8_t buf[256];
    size_t n;
    pthread_mutex_lock(&g_mu);
    n = g_replyn;
    memcpy(buf, g_reply, n);
    pthread_mutex_unlock(&g_mu);
    for (size_t off = 0; off < n; ) {
        ssize_t w = send(fd, buf + off, n - off, MSG_NOSIGNAL);
        if (w <= 0) break;
        off += (size_t)w;
    }
    shutdown(fd, SHUT_WR);
    char sink[4096];
    while (recv(fd, sink, sizeof sink, 0) > 0) {}
    close(fd);
    return NULL;
}

static void *proxy_server(void *arg)
{
    int lfd = (int)(intptr_t)arg;
    for (;;) {
        int c = accept(lfd, NULL, NULL);
        if (c < 0) continue;
        pthread_t t;
        if (pthread_create(&t, NULL, proxy_conn, (void *)(intptr_t)c)) { close(c); continue; }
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

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    (void)argc; (void)argv;
    signal(SIGPIPE, SIG_IGN);
    int lfd = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    socklen_t al = sizeof a;
    if (lfd < 0 || bind(lfd, (struct sockaddr *)&a, sizeof a) || listen(lfd, 64) || getsockname(lfd, (struct sockaddr *)&a, &al)) {
        perror("fuzz_relay_tcp: fake proxy listener");
        abort();
    }
    g_px_port = ntohs(a.sin_port);
    pthread_t t;
    if (pthread_create(&t, NULL, proxy_server, (void *)(intptr_t)lfd)) abort();
    pthread_detach(t);
    g_tport = free_port(SOCK_STREAM);
    g_uport = free_port(SOCK_DGRAM);
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 2) return -1;
    if (size > 65536) return -1;
    uint8_t opt = data[0];
    size_t rest = size - 2, pn = data[1] < rest ? data[1] : rest;

    pthread_mutex_lock(&g_mu);
    for (int i = 1; i <= 2; i++) {
        memset(&g_px[i], 0, sizeof g_px[i]);
        g_px[i].id = (uint32_t)i;
        snprintf(g_px[i].name, 64, "px%d", i);
        snprintf(g_px[i].host, 256, "127.0.0.1");
        g_px[i].port = g_px_port;
        g_px[i].send_domain = (opt & 0x20) != 0;
        if (opt & 2) { snprintf(g_px[i].user, 256, "user"); snprintf(g_px[i].pass, 256, "secret"); }
    }
    g_px[1].type = (opt & 1) ? PROXY_TYPE_SOCKS5 : PROXY_TYPE_HTTP;
    g_px[2].type = (opt & 1) ? PROXY_TYPE_HTTP : PROXY_TYPE_SOCKS5;
    memcpy(g_reply, data + 2, pn);
    g_replyn = pn;
    pthread_mutex_unlock(&g_mu);

    struct pb_relay_cfg cfg = { g_tport, g_uport, 64, 30, 30, 5 };
    if (pb_relay_start(&cfg) != 0) return 0;

    int fd = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    socklen_t al = sizeof a;
    if (fd < 0 || bind(fd, (struct sockaddr *)&a, sizeof a) || getsockname(fd, (struct sockaddr *)&a, &al)) {
        if (fd >= 0) close(fd);
        pb_relay_stop();
        return 0;
    }
    static const uint8_t actions[4] = { PB_ACT_PROXY, PB_ACT_PROXY, PB_ACT_DECIDE, PB_ACT_BLOCK };
    pthread_mutex_lock(&g_mu);
    memset(&g_slot, 0, sizeof g_slot);
    g_slot.used = true;
    g_slot.ip_be = a.sin_addr.s_addr;
    g_slot.port = ntohs(a.sin_port);
    struct pb_orig *o = &g_slot.o;
    memset(o->addr + 10, 0xff, 2);
    o->addr[12] = 93; o->addr[13] = 184; o->addr[14] = 216; o->addr[15] = 34;
    o->port = (opt & 4) ? 53 : 80;
    o->family = AF_INET; o->proto = IPPROTO_TCP;
    o->action = actions[(opt >> 3) & 3];
    o->proxy_id = 1;
    o->pid = (opt >> 6) & 1;
    pthread_mutex_unlock(&g_mu);

    struct sockaddr_in r = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK), .sin_port = htons(g_tport) };
    if (connect(fd, (struct sockaddr *)&r, sizeof r) == 0) {
        const uint8_t *app = data + 2 + pn;
        size_t an = rest - pn;
        for (size_t off = 0; off < an; ) {
            ssize_t w = send(fd, app + off, an - off, MSG_NOSIGNAL);
            if (w <= 0) break;
            off += (size_t)w;
        }
        shutdown(fd, SHUT_WR);
        char sink[4096];
        while (recv(fd, sink, sizeof sink, 0) > 0) {}
    }
    close(fd);
    pb_relay_stop();
    pthread_mutex_lock(&g_mu);
    g_slot.used = false;
    pthread_mutex_unlock(&g_mu);
    pb_dns_clear();
    return 0;
}
