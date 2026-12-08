#!/usr/bin/env bash
#
# mayhem/build.sh — build xca's fuzz harnesses and its own test suite.
#
#  1) mayhem/build-fuzz : upstream's CMake build of the static lib `xcalib` with ASan+UBSan
#     (halting), SanCov (-fsanitize=fuzzer-no-link) and DWARF 3.
#  2) one libFuzzer binary + one -standalone reproducer per mayhem/harnesses/fuzz_*.cpp, and one
#     file-input binary per mayhem/harnesses/file_*.cpp, all linked against that lib →
#     /mayhem/fuzz_<name>{,-standalone}, /mayhem/file_<name>.
#  3) mayhem/build-tests : a separate, normal-flags build of the `xca` CLI and upstream's QtTest
#     unit tests (lib/test_*.cpp, test/*.cpp -> testxca) that mayhem/test.sh runs.
# Both build dirs are gitignored by mayhem/.gitignore. Re-runnable and offline (apt deps only).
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
OUT="$SRC"

# 1) Sanitized + coverage-instrumented xcalib.
FUZZ_FLAGS="$SANITIZER_FLAGS $DEBUG_FLAGS -O1 -fsanitize=fuzzer-no-link"
cmake -S "$SRC" -B "$SRC/mayhem/build-fuzz" -G Ninja \
  -DBUILD_TESTING=OFF \
  -DCMAKE_C_FLAGS="$FUZZ_FLAGS" \
  -DCMAKE_CXX_FLAGS="$FUZZ_FLAGS" \
  -DCMAKE_EXE_LINKER_FLAGS="$SANITIZER_FLAGS"
cmake --build "$SRC/mayhem/build-fuzz" -j"$MAYHEM_JOBS" --target xcalib

# 2) Harnesses.
B="$SRC/mayhem/build-fuzz"
QTINC="$(pkg-config --variable=includedir Qt6Core)"
INCS=(-I"$SRC" -I"$SRC/lib" -I"$B" -I"$B/lib" -I"$B/lib/xcalib_autogen/include" -I"$B/xcalib_autogen/include"
      $(pkg-config --cflags Qt6Core Qt6Gui Qt6Widgets Qt6Sql Qt6Help))
LIBS=("$B/lib/libxcalib.a" $(pkg-config --libs Qt6Help Qt6Sql Qt6Widgets Qt6Gui Qt6Core) -lcrypto -lpthread)
# The lib may land in $B or $B/lib depending on the CMake layout.
[ -f "${LIBS[0]}" ] || LIBS[0]="$(find "$B" -name libxcalib.a -print -quit)"
CXXF=(-std=c++17 -fPIC $SANITIZER_FLAGS $DEBUG_FLAGS -O1)

$CXX $SANITIZER_FLAGS $DEBUG_FLAGS -c "$SRC/mayhem/lsan_off.cc" -o "$B/lsan_off.o"
$CC $SANITIZER_FLAGS $DEBUG_FLAGS -c "$STANDALONE_FUZZ_MAIN" -o "$B/standalone_main.o"

for h in "$SRC"/mayhem/harnesses/fuzz_*.cpp; do
  n="$(basename "$h" .cpp)"
  $CXX "${CXXF[@]}" -fsanitize=fuzzer-no-link "${INCS[@]}" -c "$h" -o "$B/$n.o"
  $CXX "${CXXF[@]}" $LIB_FUZZING_ENGINE "$B/$n.o" "$B/lsan_off.o" "${LIBS[@]}" -o "$OUT/$n"
  $CXX "${CXXF[@]}" "$B/$n.o" "$B/standalone_main.o" "$B/lsan_off.o" "${LIBS[@]}" -o "$OUT/$n-standalone"
done

# File-input targets (one process per input, `cmd: /mayhem/file_<name> @@`): their own main(), no
# libFuzzer runtime, so each binary is also its own reproducer.
for h in "$SRC"/mayhem/harnesses/file_*.cpp; do
  n="$(basename "$h" .cpp)"
  $CXX "${CXXF[@]}" "${INCS[@]}" -c "$h" -o "$B/$n.o"
  $CXX "${CXXF[@]}" "$B/$n.o" "$B/lsan_off.o" "${LIBS[@]}" -o "$OUT/$n"
done

# 3) Test build with the project's normal flags (oracle for mayhem/test.sh).
cmake -S "$SRC" -B "$SRC/mayhem/build-tests" -G Ninja \
  -DBUILD_TESTING=ON -DCMAKE_BUILD_TYPE=Release \
  -DCMAKE_C_FLAGS="$COVERAGE_FLAGS" -DCMAKE_CXX_FLAGS="$COVERAGE_FLAGS" \
  -DCMAKE_EXE_LINKER_FLAGS="$COVERAGE_FLAGS"
cmake --build "$SRC/mayhem/build-tests" -j"$MAYHEM_JOBS" --target xca tests
