// libFuzzer harness: DNS response parser (the relay's "DNS tap", pb_dns_observe) + the IP->name table it feeds.
// The input is one DNS response message as seen on the wire (no TCP length prefix).
// pb_dns keeps a process-global table; it is cleared at the end of every input so each result depends only on that input.
#include <stddef.h>
#include <stdint.h>
#include "pb_dns.h"

static void visit(uint32_t ip, const char *const *names, int n, void *ctx)
{
    (void)ip;
    size_t *acc = ctx;
    for (int i = 0; i < n; i++) for (const char *c = names[i]; *c; c++) *acc += (unsigned char)*c;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    struct pb_dns_result r;
    char names[PB_DNS_MAX_NAMES][256];
    pb_dns_observe(data, size, &r);
    for (int i = 0; i < r.nips && i < 32; i++) pb_dns_lookup(r.ips[i], names, PB_DNS_MAX_NAMES);
    size_t acc = 0;
    pb_dns_for_each(visit, &acc);
    pb_dns_clear();
    return 0;
}
