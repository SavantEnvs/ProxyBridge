#!/usr/bin/env bash
# mayhem/test.sh — runs ProxyBridge's own unit tests (built by mayhem/build.sh): rules, DNS, IPC, /proc helpers, .pbprofile,
# and the root-free relay tests (relay_test over pb_relay.c, sigpipe_test) that upstream CI runs via run_relay_test.sh plain.
# Each test asserts known-answer values and prints a summary line; a test passes only if it exits 0 AND prints its pass line.
# Left out on purpose: Linux/gui/tests/run_tests.sh (needs gtk+-3.0 and glib-2.0 via pkg-config, not in the image), and
# Linux/tests/deploy_select_test.sh / setup_arch_test.sh (test the deploy.sh/setup.sh installer scripts, which no target
# reaches). The Linux/tests e2e scripts need root, eBPF and live proxies.
set -uo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
: "${SRC:=/mayhem}"
cd "$SRC"

emit_ctrf() {
  local tool="$1" passed="$2" failed="$3" skipped="${4:-0}" pending="${5:-0}" other="${6:-0}"
  local tests=$(( passed + failed + skipped + pending + other ))
  cat > "${CTRF_REPORT:-$SRC/ctrf-report.json}" <<JSON
{
  "results": {
    "tool": { "name": "$tool" },
    "summary": {
      "tests": $tests,
      "passed": $passed,
      "failed": $failed,
      "pending": $pending,
      "skipped": $skipped,
      "other": $other
    }
  }
}
JSON
  printf 'CTRF {"results":{"tool":{"name":"%s"},"summary":{"tests":%d,"passed":%d,"failed":%d,"pending":%d,"skipped":%d,"other":%d}}}\n' \
    "$tool" "$tests" "$passed" "$failed" "$pending" "$skipped" "$other"
  [ "$failed" -eq 0 ]
}

T="$SRC/build/mayhem/tests"
# relay_test's churn/perf/throughput cases default to 100k TCP + 20k UDP connections and 256 MB of data; these reduced
# counts (read only by relay_test) keep all of its cases but finish the suite in about a minute.
export PB_CHURN_TCP=2000 PB_CHURN_UDP=500 PB_PERF_UDP=2000 PB_PERF_CONNS=200 THRU_MB=32 LARGE_MB=4
passed=0 failed=0
# name : regex its success line must match
for spec in "rules_test:^rules tests passed$" "dns_test:^dns tests passed$" \
            "ipc_test:^ipc_test: [1-9][0-9]* checks, 0 failed$" "proc_test:^proc_test: [1-9][0-9]* checks, 0 failed$" \
            "profile_test:^profile_test: [1-9][0-9]* checks, 0 failed$" \
            "relay_test:^RESULT: [1-9][0-9]* passed, 0 failed$" "sigpipe_test:^RESULT: 0 failed$"; do
  name="${spec%%:*}" re="${spec#*:}"
  if [ ! -x "$T/$name" ]; then echo "MISSING $T/$name (build.sh did not build it)"; failed=$((failed+1)); continue; fi
  out=$(cd "$T" && "./$name" 2>&1); rc=$?
  echo "$out" | tail -n 5
  if [ $rc -eq 0 ] && grep -Eq "$re" <<<"$out"; then echo "PASS $name"; passed=$((passed+1))
  else echo "FAIL $name (exit $rc)"; failed=$((failed+1)); fi
done
emit_ctrf "proxybridge-unit" "$passed" "$failed"
