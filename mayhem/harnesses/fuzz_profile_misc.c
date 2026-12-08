// libFuzzer harness: the other pb_profile.c readers of outside data — the update feed fetched from the network
// (pbp_update_parse_arch + pbp_version_newer), settings.json (pbp_settings_load), and profile file names
// (pbp_name_from_filename -> pbp_filename_for round trip). Byte 0 picks the reader; the rest is its input.
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "pb_profile.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 1) return -1;
    uint8_t sel = data[0];
    data++, size--;
    char *buf = malloc(size + 1);
    if (!buf) return 0;
    memcpy(buf, data, size);
    buf[size] = 0;

    switch (sel % 3) {
    case 0: {
        char *v = NULL, *d = NULL, *n = NULL;
        const char *arch = (sel & 0x80) ? "arm64" : "x64";
        if (pbp_update_parse_arch(buf, size, arch, &v, &d, &n) == 0 && v) {
            pbp_version_newer(v, "4.0.0");
            pbp_version_newer("4.0.0", v);
        }
        free(v), free(d), free(n);
        break;
    }
    case 1: {
        const char *tmp = getenv("TMPDIR");
        char path[4096];
        snprintf(path, sizeof path, "%s/pbsettingsXXXXXX", tmp && *tmp ? tmp : "/tmp");
        int fd = mkstemp(path);
        if (fd < 0) break;
        size_t off = 0;
        while (off < size) {
            ssize_t w = write(fd, data + off, size - off);
            if (w <= 0) break;
            off += (size_t)w;
        }
        close(fd);
        char *active = NULL;
        bool upd = false, boot = false;
        pbp_settings_load(path, &active, &upd, &boot);
        free(active);
        unlink(path);
        break;
    }
    default: {
        // a file name is a C string: stop at the first NUL
        char *name = pbp_name_from_filename(buf);
        if (name) {
            char *fn = pbp_filename_for(name);
            if (fn) {
                char *again = pbp_name_from_filename(fn);
                if (!again || strcmp(again, name)) abort();   // name -> file name -> name must be the identity
                free(again);
                free(fn);
            }
            free(name);
        }
        break;
    }
    }
    free(buf);
    return 0;
}
