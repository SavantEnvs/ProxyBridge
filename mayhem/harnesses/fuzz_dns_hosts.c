// libFuzzer harness: the /etc/hosts reader (pb_dns_load_hosts) that seeds the IP->name table.
// The input is written to a private temp file (TMPDIR, mkstemp) because the API takes a path; the table is cleared per input.
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include "pb_dns.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    const char *tmp = getenv("TMPDIR");
    char path[4096];
    snprintf(path, sizeof path, "%s/pbhostsXXXXXX", tmp && *tmp ? tmp : "/tmp");
    int fd = mkstemp(path);
    if (fd < 0) return 0;
    size_t off = 0;
    while (off < size) {
        ssize_t w = write(fd, data + off, size - off);
        if (w <= 0) break;
        off += (size_t)w;
    }
    close(fd);
    struct pb_dns_result r;
    char names[PB_DNS_MAX_NAMES][256];
    pb_dns_load_hosts(path, &r);
    for (int i = 0; i < r.nips && i < 32; i++) pb_dns_lookup(r.ips[i], names, PB_DNS_MAX_NAMES);
    unlink(path);
    pb_dns_clear();
    return 0;
}
