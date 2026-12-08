// libFuzzer harness: the .pbprofile JSON reader (pbp_parse), the serializer, and the host-list split/merge helpers.
// Mirrors upstream's own mutation loop (Linux/profile/tests/profile_test.c test_fuzz): anything accepted must survive a
// serialize -> parse round trip.
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "pb_profile.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    char *buf = malloc(size + 1);
    if (!buf) return 0;
    memcpy(buf, data, size);
    buf[size] = 0;
    struct pbp_profile p;
    char err[256];
    if (pbp_parse(buf, size, &p, err, sizeof err) == 0) {
        char *out = pbp_serialize(&p);
        if (out) {
            struct pbp_profile q;
            if (pbp_parse(out, strlen(out), &q, err, sizeof err) != 0) abort();   // the writer's output must read back
            pbp_free(&q);
            free(out);
        }
        for (size_t i = 0; i < p.nrules; i++) {
            char *ips = NULL, *domains = NULL;
            if (!p.rules[i].hosts) continue;
            pbp_split_hosts(p.rules[i].hosts, &ips, &domains);
            char *merged = pbp_merge_hosts(ips ? ips : "", domains ? domains : "");
            free(merged);
            free(ips);
            free(domains);
        }
        pbp_free(&p);
    }
    free(buf);
    return 0;
}
