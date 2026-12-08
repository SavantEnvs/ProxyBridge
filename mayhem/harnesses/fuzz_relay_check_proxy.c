// libFuzzer harness: the relay's proxy-client handshakes against a hostile upstream proxy, through the public proxy check
// (pb_relay_check_proxy): SOCKS5 method/auth/CONNECT replies (socks5_request), HTTP CONNECT responses (http_connect), the
// HEAD probe through the tunnel, and the SOCKS5 UDP ASSOCIATE reply.
//
// A loopback "proxy" created once in LLVMFuzzerInitialize answers EVERY connection the check opens with the same bytes (the
// input after byte 0), then half-closes and waits for the client to hang up. Byte 0 picks the proxy type, whether
// credentials are configured, the target form (IPv4 / IPv6 / name) and whether port 80 (page probe) is used.
// Kept across inputs: only the listening socket and the server thread's stop pipe (both reset per input), and the fake
// pb_core_* callbacks below, which are stateless.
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

// ---- the relay's core callbacks (the relay is linked without the core; none of these are reached by the check except
// pb_core_route_desc, the rest only satisfy the link, as in upstream's Linux/src/tests/relay_test.c) ----
int  pb_core_take_tcp_orig(uint32_t ip, uint16_t port, struct pb_orig *out) { (void)ip; (void)port; (void)out; return -1; }
int  pb_core_get_udp_flow(uint32_t ip, struct pb_orig *out) { (void)ip; (void)out; return -1; }
int  pb_core_name_for(const struct pb_orig *o, char *out, size_t n) { (void)o; if (n) out[0] = 0; return -1; }
int  pb_core_is_proxy_process(uint32_t pid, uint32_t id) { (void)pid; (void)id; return 0; }
int  pb_core_udp_sender_ok(const struct pb_orig *o, uint16_t p) { (void)o; (void)p; return 0; }
void pb_core_decide(const struct pb_orig *o, struct pb_decision *out) { (void)o; memset(out, 0, sizeof *out); out->action = PB_ACT_DIRECT; }
int  pb_core_get_proxy(uint32_t id, struct pb_proxy *out) { (void)id; (void)out; return -1; }
int  pb_core_get_route(uint32_t id, struct pb_proxy hops[PB_MAX_HOPS]) { (void)id; (void)hops; return -1; }
void pb_core_route_desc(const struct pb_proxy *hops, int n, char *out, size_t size) { snprintf(out, size, "%s, %d hops", hops[0].name, n); }
void pb_core_log(const char *fmt, ...) { (void)fmt; }
void pb_core_flow_event(const struct pb_orig *o, int action) { (void)o; (void)action; }
void pb_core_dns_observe(const uint8_t *m, size_t len) { (void)m; (void)len; }

static int lfd = -1;
static uint16_t lport;

struct srv { const uint8_t *data; size_t len; int stopfd; };

static void *serve(void *arg)
{
    struct srv *s = arg;
    for (;;) {
        struct pollfd p[2] = { { .fd = lfd, .events = POLLIN }, { .fd = s->stopfd, .events = POLLIN } };
        if (poll(p, 2, -1) < 0) continue;
        if (p[1].revents) break;
        if (!(p[0].revents & POLLIN)) continue;
        int c = accept(lfd, NULL, NULL);
        if (c < 0) continue;
        size_t off = 0;
        while (off < s->len) {
            ssize_t w = send(c, s->data + off, s->len - off, MSG_NOSIGNAL);
            if (w <= 0) break;
            off += (size_t)w;
        }
        shutdown(c, SHUT_WR);
        char sink[4096];
        while (recv(c, sink, sizeof sink, 0) > 0) {}
        close(c);
    }
    return NULL;
}

static void sink_line(const char *line, void *user) { size_t *n = user; *n += strlen(line); }

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    (void)argc; (void)argv;
    signal(SIGPIPE, SIG_IGN);
    lfd = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK), .sin_port = 0 };
    socklen_t al = sizeof a;
    if (lfd < 0 || bind(lfd, (struct sockaddr *)&a, sizeof a) || listen(lfd, 16) || getsockname(lfd, (struct sockaddr *)&a, &al)) {
        perror("fuzz_relay_check_proxy: loopback listener");
        abort();
    }
    lport = ntohs(a.sin_port);
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 1) return -1;
    if (size > 65536) return -1;   // more than a proxy can make the client read: the handshake buffers are a few KiB
    uint8_t ctl = data[0];
    struct pb_proxy px;
    memset(&px, 0, sizeof px);
    px.id = 1;
    px.type = (ctl & 1) ? PROXY_TYPE_SOCKS5 : PROXY_TYPE_HTTP;
    snprintf(px.name, sizeof px.name, "fuzz");
    snprintf(px.host, sizeof px.host, "127.0.0.1");
    px.port = lport;
    if (ctl & 2) { snprintf(px.user, sizeof px.user, "user"); snprintf(px.pass, sizeof px.pass, "secret"); }
    px.send_domain = (ctl & 32) != 0;
    static const char *const hosts[] = { "93.184.216.34", "2001:db8::1", "example.com", "a.very.long.name.example.org" };
    const char *host = hosts[(ctl >> 2) & 3];
    uint16_t port = (ctl & 16) ? 443 : 80;

    int pp[2];
    if (pipe(pp)) return 0;
    struct srv s = { .data = data + 1, .len = size - 1, .stopfd = pp[0] };
    pthread_t th;
    if (pthread_create(&th, NULL, serve, &s)) { close(pp[0]); close(pp[1]); return 0; }
    size_t total = 0;
    pb_relay_check_proxy(&px, host, port, sink_line, &total);
    char buf[512];
    pb_relay_test_proxy(&px, host, port, buf, sizeof buf);
    (void)!write(pp[1], "x", 1);
    pthread_join(th, NULL);
    close(pp[0]);
    close(pp[1]);
    return 0;
}
