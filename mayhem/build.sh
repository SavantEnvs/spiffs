#!/usr/bin/env bash
#
# mayhem/build.sh — build this repo's fuzz harness(es). EDIT per repo.
#
# Runs inside the commit image (mayhem/Dockerfile) as `mayhem` in /mayhem. The base image
# (ghcr.io/savantenvs/base) already exports the build contract — use these, don't redefine:
#   CC, CXX             stock clang / clang++
#   LIB_FUZZING_ENGINE  -fsanitize=fuzzer   (link into each harness that has a LLVMFuzzer entry)
#   SANITIZER_FLAGS     -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer
#                       (ASan + UBSan, both set to HALT — so Mayhem catches memory AND UB defects)
#   DEBUG_FLAGS         -g -gdwarf-3   (DWARF debug info — always on for fuzz/standalone builds,
#                       independent of the sanitizer off-switch; DWARF version must be < 4)
#   RUST_DEBUG_FLAGS    -C debuginfo=2 -C force-frame-pointers=yes -C llvm-args=-gdwarf-3
#                       (thread through RUSTFLAGS on every cargo-fuzz build)
#   GO_DEBUG_FLAGS      -gcflags=all=-N -l
#                       (thread through go build / go-fuzz-build so the linked ELF keeps symbols)
#   SRC                 /mayhem (the repo source)
#
# Contract: build EVERYTHING here — one runnable binary per fuzz harness, AND the project's test
# suite (so mayhem/test.sh only has to RUN it, never compile). Keep it ADDITIVE (build upstream as
# upstream documents; don't edit upstream files). IMPORTANT: build the PROJECT ITSELF with
# $SANITIZER_FLAGS and $DEBUG_FLAGS (not just the harness) so the fuzzed code is instrumented
# AND carries DWARF < 4 symbols — otherwise ASan/UBSan only see the harness, not the library
# you're trying to find bugs in, and backtraces won't resolve project source lines. Build the TEST
# suite with the project's NORMAL flags (a clean, independent build) so test.sh stays an honest
# functional oracle and won't false-fail on benign UB. Leave the test binary/runner where test.sh
# expects it.
set -euo pipefail

# clang rejects SOURCE_DATE_EPOCH='' (empty) — it must be unset or a valid integer.
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH

# Build knobs come from the ENVIRONMENT (overridable), with sane defaults — no if-statements,
# just parameter-expansion fallbacks. Default sanitizers are the base's ASan+UBSan (halting); override
# per build via the Dockerfile's `--build-arg SANITIZER_FLAGS="..."`.
# NB: SANITIZER_FLAGS uses `=` (no colon) on purpose — `=` only fills when the var is UNSET, so an
# explicit EMPTY value (`--build-arg SANITIZER_FLAGS=`) is honored and builds with NO sanitizers
# (useful when you want the program's natural crash / full backtrace, not an ASan report). The other
# knobs use `:=` (default on empty too). MAYHEM_JOBS sets build parallelism (falls back to nproc).
: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
# DEBUG_FLAGS carries DWARF debug info INDEPENDENTLY of the sanitizer off-switch (so an empty
# SANITIZER_FLAGS still yields DWARF symbols). DWARF MUST be < 4 (Mayhem triage can't read >=4); clang-19's
# plain `-g` emits DWARF-5, so `-gdwarf-3` is explicit. Apply $DEBUG_FLAGS to the fuzz/harness/standalone
# builds (NOT the test/oracle build). Rust/Go carry the same intent via their language flags below.
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${RUST_DEBUG_FLAGS:=-C debuginfo=2 -C force-frame-pointers=yes -C llvm-args=-gdwarf-3}"
: "${GO_DEBUG_FLAGS:=-gcflags=all=-N -l}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${MAYHEM_JOBS:=$(nproc)}"
# COVERAGE_FLAGS: empty by default → no effect on the normal oracle build. Set it via the Dockerfile's
# `--build-arg COVERAGE_FLAGS="-fprofile-instr-generate -fcoverage-mapping"` to instrument the TEST
# build for source-coverage measurement (how much of the project the test suite actually exercises —
# a quality signal for the oracle; complements the anti-reward-hack sabotage check). APPEND it to the
# test build's compile+link flags in step 3 (NOT the fuzz build); after `test.sh` runs, merge with
# `llvm-profdata` and report with `llvm-cov`. Empty value is honored (`=`, not `:=`).
: "${COVERAGE_FLAGS=}"
export SANITIZER_FLAGS DEBUG_FLAGS RUST_DEBUG_FLAGS GO_DEBUG_FLAGS CC CXX LIB_FUZZING_ENGINE MAYHEM_JOBS COVERAGE_FLAGS

cd "$SRC"

# SPIFFS is plain C with a hand-written makefile that builds only the test bench; the library is
# the five src/spiffs_*.c files. We compile them directly (no makefile, no objects in the tree) so
# every output lands in mayhem/out/ (gitignored).
OUT="$SRC/mayhem/out"
mkdir -p "$OUT"
LIB_SRCS="src/spiffs_cache.c src/spiffs_check.c src/spiffs_gc.c src/spiffs_hydrogen.c src/spiffs_nucleus.c"
TEST_SRCS="src/test/main.c src/test/test_spiffs.c src/test/test_dev.c src/test/test_check.c \
  src/test/test_hydrogen.c src/test/test_bugreports.c src/test/testsuites.c src/test/testrunner.c"
INC="-Isrc -Isrc/default -Isrc/test"
# NO_TEST: upstream's params_test.h without the test bench's lock hooks (its library-only build,
# `make NO_TEST=1`). The on-flash layout is upstream's DEFAULT (SPIFFS_ALIGNED_OBJECT_INDEX_TABLES=0,
# what real devices use), so the fuzzed images are the format deployed in the field.
# -fno-sanitize=alignment only: that layout packs the object index header so its spiffs_page_ix
# table is 2-byte misaligned by design (spiffs_nucleus.c reads/writes it in place), and UBSan's
# alignment check would halt on nearly every input. ASan and the rest of UBSan stay on and halting.
LIB_DEFS="-DNO_TEST"
FUZZ_CFLAGS="$SANITIZER_FLAGS $DEBUG_FLAGS -O1 -fno-sanitize=alignment"

"$CC" $FUZZ_CFLAGS -c mayhem/lsan_off.c -o "$OUT/lsan_off.o"
"$CC" $FUZZ_CFLAGS -c "$STANDALONE_FUZZ_MAIN" -o "$OUT/standalone_main.o"

# 1+2) libFuzzer harnesses, each with the sanitized library compiled in, plus standalone reproducers.
#   fuzz_image: SPIFFS_USE_MAGIC=0 so mount accepts any image (the magic would gate every block
#               behind a value derived from geometry) and the parser itself is fuzzed.
#   fuzz_ops:   upstream's test configuration (params_test.h: magic, magic length, fd offset).
build_fuzzer() {
  local name="$1"; shift
  "$CC" $FUZZ_CFLAGS $LIB_FUZZING_ENGINE $INC $LIB_DEFS "$@" \
    "mayhem/harnesses/$name.c" $LIB_SRCS "$OUT/lsan_off.o" -o "$OUT/$name"
  "$CC" $FUZZ_CFLAGS $INC $LIB_DEFS "$@" \
    "mayhem/harnesses/$name.c" $LIB_SRCS "$OUT/standalone_main.o" "$OUT/lsan_off.o" -o "$OUT/$name-standalone"
}
build_fuzzer fuzz_image -DSPIFFS_USE_MAGIC=0 -DSPIFFS_USE_MAGIC_LENGTH=0
build_fuzzer fuzz_ops

# 2b) Upstream's own AFL target: the test bench `linux_spiffs_test -f afl_test` (FUZZING.md), built
#     with afl-clang-fast and the same sanitizers. Its own reproducer outside afl-fuzz.
#     -fno-sanitize=function only: upstream's test runner (src/test/testrunner.c:187) calls every
#     test's setup/teardown through a function pointer of a different prototype, which UBSan's
#     `function` check halts on before any input is read. ASan and the rest of UBSan stay on.
#     -fno-sanitize=alignment (in FUZZ_CFLAGS) for the same reason as the libFuzzer targets above.
AFL_CC=afl-clang-fast
"$AFL_CC" $FUZZ_CFLAGS -c mayhem/lsan_off.c -o "$OUT/lsan_off_afl.o"
AFL_QUIET=1 "$AFL_CC" $FUZZ_CFLAGS -fno-sanitize=function $INC -D_SPIFFS_TEST $LIB_SRCS $TEST_SRCS "$OUT/lsan_off_afl.o" \
  -o "$OUT/linux_spiffs_test_afl"

# 3) Upstream's test suite (the same binary `make test` builds), with the project's normal flags.
"$CC" -g $COVERAGE_FLAGS $INC -D_SPIFFS_TEST $LIB_SRCS $TEST_SRCS -o "$OUT/linux_spiffs_test" $COVERAGE_FLAGS

echo "built: $(ls "$OUT")"
