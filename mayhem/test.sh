#!/usr/bin/env bash
#
# mayhem/test.sh — RUN this repo's OWN functional test suite (already built by mayhem/build.sh).
# exit 0 = pass. EDIT per repo. PATCH-grade oracle: after an agent patches the source, the grader
# rebuilds (build.sh) then runs this. DELETE this file if the repo has no meaningful tests.
#
# IMPORTANT:
#  * Must assert BEHAVIOR/OUTPUT, not just exit status. The oracle has to check asserted values /
#    golden-output diffs / known-answer results — so a PATCH that "fixes" a bug by making the program
#    exit(0) (or any no-op) FAILS here. Running inputs and checking only "exit 0 / didn't crash" is
#    NOT a functional test (it's trivially reward-hackable) — use the project's real assertion suite.
#  * Do NOT build here — mayhem/build.sh already compiled the test suite (with the project's normal
#    flags). This script only RUNS the pre-built tests and reports counts. If the test runner is
#    missing, that's a build.sh bug — fail loudly rather than silently rebuilding.
#  * REQUIRED OUTPUT — a CTRF (https://ctrf.io) summary so Mayhem/the PATCH grader reads the counts:
#      - writes a CTRF JSON report to ${CTRF_REPORT:-$SRC/ctrf-report.json}, and
#      - prints a one-line `CTRF {...}` marker to stdout (same JSON, compact).
#    Only `results.summary` (with tests/passed/failed/pending/skipped/other) is required.
#    Use the emit_ctrf helper below; it computes tests = passed+failed+skipped and sets the exit
#    code (0 iff failed==0). Map your framework's output to passed/failed/skipped.
set -uo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
: "${MAYHEM_JOBS:=$(nproc)}"   # build parallelism; env-overridable, falls back to nproc (use -j"$MAYHEM_JOBS")
cd "$SRC"

# emit_ctrf <tool> <passed> <failed> [skipped] [pending] [other]
# Writes a CTRF report (file + stdout `CTRF {...}` marker) and returns non-zero iff failed>0.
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

# Upstream's own suite: src/test/* (91 tests: API, check, hydrogen, bug-report regressions), each
# comparing SPIFFS file contents against reference files and asserting return codes / fs state.
# build.sh built it (same sources and defines as upstream's `make test`). The runner writes its
# reference files under /dev/shm/spiffs/test-data (upstream's TEST_PATH).
RUNNER="$SRC/mayhem/out/linux_spiffs_test"
if [ ! -x "$RUNNER" ]; then
  echo "test runner $RUNNER missing — mayhem/build.sh should have built it" >&2
  emit_ctrf "spiffs-testrunner" 0 1 0
  exit 1
fi
LOG="$(mktemp)"
( cd "$SRC" && "$RUNNER" ) > "$LOG" 2>&1
rc=$?
tail -n 8 "$LOG"
# Final report lines: "Test report, N tests" / "P succeeded" / "F failed" / "S stopped"
total=$(sed -n 's/^Test report, \([0-9]\+\) tests$/\1/p' "$LOG" | tail -1)
passed=$(sed -n 's/^\([0-9]\+\) succeeded$/\1/p' "$LOG" | tail -1)
failed=$(sed -n 's/^\([0-9]\+\) failed$/\1/p' "$LOG" | tail -1)
stopped=$(sed -n 's/^\([0-9]\+\) stopped$/\1/p' "$LOG" | tail -1)
rm -f "$LOG"
if [ -z "$total" ] || [ -z "$passed" ] || [ -z "$failed" ]; then
  echo "test runner produced no report (rc=$rc)" >&2
  emit_ctrf "spiffs-testrunner" 0 1 0
  exit 1
fi
stopped=${stopped:-0}
# a runner that crashed or exited non-zero, or ran fewer tests than it reports, is a failure too
[ "$rc" -eq 0 ] || failed=$(( failed + 1 ))
[ $(( passed + failed + stopped )) -ge "$total" ] || failed=$(( failed + total - passed - failed - stopped ))
emit_ctrf "spiffs-testrunner" "$passed" "$failed" 0 0 "$stopped"
