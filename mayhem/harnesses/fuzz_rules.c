// libFuzzer harness: rule pattern parsing (pb_rule_parse) and the full userspace matcher (pb_rules_eval).
// Input layout: 20 bytes of destination (family selector, 16 address bytes, port, protocol) followed by NUL-separated
// strings: process patterns, target hosts, target ports, the executable path to match, then domain names learned for it.
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include "pb_rules.h"

static const char *next_str(const char **p, const char *end)
{
    if (*p >= end) return "";
    const char *s = *p;
    const char *z = memchr(s, 0, (size_t)(end - s));
    *p = z ? z + 1 : end;
    return s;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 20) return -1;
    int family = (data[0] & 1) ? AF_INET6 : AF_INET;
    uint8_t addr[16];
    memcpy(addr, data + 1, 16);
    uint16_t port = (uint16_t)(data[17] << 8 | data[18]);
    int proto = (data[19] & 1) ? IPPROTO_UDP : IPPROTO_TCP;

    // NUL-terminated copy of the text part so every field is a C string.
    size_t tlen = size - 20;
    char *text = malloc(tlen + 1);
    if (!text) return 0;
    memcpy(text, data + 20, tlen);
    text[tlen] = 0;
    const char *p = text, *end = text + tlen + 1;
    const char *process = next_str(&p, end);
    const char *hosts = next_str(&p, end);
    const char *ports = next_str(&p, end);
    const char *exe = next_str(&p, end);
    const char *names[4];
    int nnames = 0;
    while (nnames < 4 && p < end) {
        const char *n = next_str(&p, end);
        if (*n) names[nnames++] = n;
    }

    struct pb_rule *r = calloc(1, sizeof *r);
    char err[256];
    if (r && pb_rule_parse(r, process, hosts, ports, err, sizeof err)) {
        r->enabled = true;
        r->protocol = (RuleProtocol)(data[19] >> 1) % 3;
        pb_rules_eval(r, 1, exe, family, addr, port, proto, names, nnames);
        pb_rule_match_process(r, exe);
        pb_rule_match_dest(r, family, addr, port, names, nnames);
        for (int i = 0; i < nnames; i++) {
            pb_domain_match(process, names[i]);
            pb_glob_match(process, names[i]);
        }
        pb_implicit_direct(family, addr, port, proto, data[19] & 4);
        pb_rule_free(r);
    }
    free(r);
    free(text);
    return 0;
}
