#!/usr/bin/env bash
# mayhem/build.sh — builds ProxyBridge's Linux userspace parsers into libFuzzer harnesses (+ standalone reproducers) and
# upstream's own unit tests. Upstream's Makefile needs bpftool/libbpf for the eBPF half, which none of these targets use, so
# (like upstream's own unit tests) the needed .c files are compiled directly.
# Outputs go to $SRC/build/mayhem (upstream's .gitignore ignores build/**).
set -euo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${MAYHEM_JOBS:=$(nproc)}"
: "${COVERAGE_FLAGS=}"
: "${SRC:=/mayhem}"
export SANITIZER_FLAGS DEBUG_FLAGS CC CXX LIB_FUZZING_ENGINE MAYHEM_JOBS COVERAGE_FLAGS

cd "$SRC"
L="$SRC/Linux"
OUT="$SRC/build/mayhem"
OBJ="$OUT/obj"
mkdir -p "$OUT" "$OBJ" "$OUT/tests"

CFLAGS_COMMON="-std=gnu11 -D_GNU_SOURCE -O1 -I$L/src -I$L/profile"

# 1) The project's sources, instrumented (ASan+UBSan, DWARF 3) + the coverage instrumentation libFuzzer needs.
FUZZ_CFLAGS="$CFLAGS_COMMON $SANITIZER_FLAGS $DEBUG_FLAGS -fsanitize=fuzzer-no-link"
for f in src/pb_dns.c src/pb_ipc.c src/pb_rules.c src/pb_relay.c profile/pb_profile.c; do
    o="$OBJ/$(basename "${f%.c}").o"
    $CC $FUZZ_CFLAGS -c "$L/$f" -o "$o"
done
$CC $SANITIZER_FLAGS $DEBUG_FLAGS -c "$SRC/mayhem/lsan_off.c" -o "$OBJ/lsan_off.o"
$CC $SANITIZER_FLAGS $DEBUG_FLAGS -c "$STANDALONE_FUZZ_MAIN" -o "$OBJ/standalone_main.o"

# 2) Harnesses: libFuzzer binary + standalone reproducer each.
link() {  # link <name> <objs...>
    local name="$1"; shift
    $CC $FUZZ_CFLAGS -c "$SRC/mayhem/harnesses/$name.c" -o "$OBJ/$name.o"
    $CC $SANITIZER_FLAGS $DEBUG_FLAGS $LIB_FUZZING_ENGINE "$OBJ/$name.o" "$@" "$OBJ/lsan_off.o" -lpthread -o "$OUT/$name"
    $CC $SANITIZER_FLAGS $DEBUG_FLAGS "$OBJ/standalone_main.o" "$OBJ/$name.o" "$@" "$OBJ/lsan_off.o" -lpthread \
        -o "$OUT/$name-standalone"
}
link fuzz_dns_observe  "$OBJ/pb_dns.o"
link fuzz_dns_hosts    "$OBJ/pb_dns.o"
link fuzz_ipc          "$OBJ/pb_ipc.o"
link fuzz_rules        "$OBJ/pb_rules.o"
link fuzz_profile      "$OBJ/pb_profile.o"
link fuzz_profile_misc "$OBJ/pb_profile.o"
link fuzz_relay_check_proxy "$OBJ/pb_relay.o"
link fuzz_relay_udp "$OBJ/pb_relay.o" "$OBJ/pb_dns.o"
link fuzz_relay_tcp "$OBJ/pb_relay.o" "$OBJ/pb_dns.o"

# 3) Upstream's unit tests (Linux/src/Makefile test-rules, Linux/profile/tests/run_tests.sh) with normal flags.
TCFLAGS="-std=gnu11 -D_GNU_SOURCE -O1 -g $COVERAGE_FLAGS"
$CC $TCFLAGS "$L/src/tests/rules_test.c"  "$L/src/pb_rules.c" -o "$OUT/tests/rules_test"
$CC $TCFLAGS "$L/src/tests/dns_test.c"    "$L/src/pb_dns.c"   -lpthread -o "$OUT/tests/dns_test"
$CC $TCFLAGS "$L/src/tests/ipc_test.c"    "$L/src/pb_ipc.c"   -lpthread -o "$OUT/tests/ipc_test"
$CC $TCFLAGS "$L/src/tests/proc_test.c"   "$L/src/pb_proc.c"  -o "$OUT/tests/proc_test"
$CC $TCFLAGS "$L/profile/tests/profile_test.c" "$L/profile/pb_profile.c" -o "$OUT/tests/profile_test"
# The root-free relay tests, with Linux/src/tests/run_relay_test.sh plain's flags (relay_test at -O2, as upstream does).
RCFLAGS="-std=gnu11 -Wall -Wextra -O1 -g -D_GNU_SOURCE -fstack-protector-strong -I$L/src $COVERAGE_FLAGS"
$CC $RCFLAGS -O2 "$L/src/tests/relay_test.c" "$L/src/pb_relay.c" -lpthread -o "$OUT/tests/relay_test"
$CC $RCFLAGS "$L/src/tests/sigpipe_test.c" -lpthread -o "$OUT/tests/sigpipe_test"
echo "build.sh: done -> $OUT"
