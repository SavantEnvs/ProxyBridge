// libFuzzer harness: the service's IPC framing (pb_ipc.c) — what an unprivileged client sends the root daemon.
// 1) pb_ipc_decode on the input as a frame payload, then re-encode the decoded message and decode it again (round trip).
// 2) The whole input streamed through a socketpair into pb_ipc_recv until it reports end/format error.
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
#include "pb_ipc.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    pb_msg m;
    if (pb_ipc_decode(data, size, &m) == 0) {
        size_t elen = 0;
        unsigned char *enc = pb_ipc_encode(m.n, (const char *const *)m.f, m.len, &elen);
        if (enc) {
            pb_msg m2;
            if (elen >= 4 && pb_ipc_decode(enc + 4, elen - 4, &m2) == 0) {
                if (m2.n != m.n) abort();
                for (unsigned i = 0; i < m.n; i++)
                    if (m2.len[i] != m.len[i] || memcmp(m2.f[i], m.f[i], m.len[i])) abort();
                pb_msg_free(&m2);
            }
            free(enc);
        }
        pb_msg_free(&m);
    }

    // Stream path: socket buffers hold far more than a fuzz input; inputs too large to fit are skipped (write would block).
    if (size > 65536) return 0;
    int sv[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0) return 0;
    int sz = 1 << 20;
    setsockopt(sv[0], SOL_SOCKET, SO_SNDBUF, &sz, sizeof sz);
    setsockopt(sv[1], SOL_SOCKET, SO_RCVBUF, &sz, sizeof sz);
    size_t off = 0;
    while (off < size) {
        ssize_t w = write(sv[0], data + off, size - off);
        if (w <= 0) break;
        off += (size_t)w;
    }
    close(sv[0]);
    for (int i = 0; i < 64; i++) {
        pb_msg r;
        if (pb_ipc_recv(sv[1], &r) != 0) break;
        pb_msg_free(&r);
    }
    close(sv[1]);
    return 0;
}
