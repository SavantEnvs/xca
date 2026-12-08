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

B="$SRC/mayhem/build-tests"
TD="$SRC/mayhem/testdata"
XCA="$B/xca"
[ -x "$XCA" ] || { echo "missing $XCA — mayhem/build.sh did not build the test tree" >&2; emit_ctrf "qtest+xca-cli" 0 1; exit 1; }

passed=0; failed=0; skipped=0

# 1) Upstream's QtTest suites, counted from each binary's own "Totals:" line, so a binary that
#    prints nothing counts as a failure:
#    - the six helper-class unit tests (lib/test_*.cpp, ctest label "console;lib");
#    - testxca (test/*.cpp, ctest label "gui"): newKey, importPEM, importExplicitEC, exportFormat,
#      revoke, testValidity, compareKeys and the ML-KEM/PQC tests — the import/export/database code
#      the fuzz targets exercise. It creates and removes testdb.xdb in its cwd, so it runs from a
#      scratch directory.
qtest() { # qtest <name> <binary> <cwd>
  local t="$1" bin="$2" cwd="$3" out rc tot p f s
  if [ ! -x "$bin" ]; then echo "FAIL $t: binary missing"; failed=$((failed+1)); return; fi
  out="$(cd "$cwd" && QT_QPA_PLATFORM=offscreen "$bin" 2>&1)"; rc=$?
  tot="$(printf '%s\n' "$out" | grep -E '^Totals:' | tail -1)"
  if [ -z "$tot" ]; then echo "FAIL $t: no QtTest totals (rc=$rc)"; printf '%s\n' "$out" | tail -15; failed=$((failed+1)); return; fi
  p=$(sed -E 's/.*Totals: ([0-9]+) passed.*/\1/' <<<"$tot")
  f=$(sed -E 's/.* ([0-9]+) failed.*/\1/' <<<"$tot")
  s=$(sed -E 's/.* ([0-9]+) skipped.*/\1/' <<<"$tot")
  [ "$rc" -ne 0 ] && [ "$f" -eq 0 ] && f=1
  [ "$f" -ne 0 ] && printf '%s\n' "$out" | grep -E '^(FAIL|   Loc)' | head -20
  echo "$t: $tot"
  passed=$((passed+p)); failed=$((failed+f)); skipped=$((skipped+s))
}
for t in test_biobytearray test_asn1int test_asn1time test_entropy test_x509name test_digest; do
  qtest "$t" "$B/lib/$t" "$SRC"
done
TX_HOME="$(mktemp -d)"
HOME="$TX_HOME" XDG_CONFIG_HOME="$TX_HOME/.config" XDG_DATA_HOME="$TX_HOME/.local/share" \
  qtest testxca "$B/testxca" "$TX_HOME"

# 2) Known-answer checks of the xca CLI on committed fixtures (mayhem/testdata): the import +
#    print path the fuzzers exercise. Each case greps the colour-stripped, space-squeezed output
#    for exact values.
export HOME="$(mktemp -d)" XCA_NO_GUI=1 QT_QPA_PLATFORM=offscreen LC_ALL=C.UTF-8
xcaout() { "$XCA" "$@" </dev/null 2>&1 | sed -E 's/\x1b\[[0-9;]*m//g' | tr -s ' '; }
check() { # check <name> <expected-substring> <xca args...>
  local name="$1" want="$2"; shift 2
  local out; out="$(cd "$TD" && xcaout "$@")"
  if grep -qF -- "$want" <<<"$out"; then echo "PASS cli:$name"; passed=$((passed+1));
  else echo "FAIL cli:$name: expected '$want'"; printf '%s\n' "$out" | tail -15; failed=$((failed+1)); fi
}
check cert-subject  "Subject: CN=xca-fuzz-ca,O=Mayhem Test,C=DE" --print cert.pem
check cert-serial   "Serial: 1234ABCD"                          --print cert.pem
check cert-sig      "Signature: sha256WithRSAEncryption"           --print cert.pem
check cert-pem      "$(sed -n 2p "$TD/cert.pem")"                    --pem cert.pem
check ec-key        "Key: EC 256 bit prime256v1"              --print ec.pem
check req-subject   "Subject: O=Mayhem,CN=xca-fuzz-req"              --print req.pem
check crl-issuer    "CN=xca-fuzz-ca,O=Mayhem Test,C=DE"              --print crl.pem
check p12-cert      "Descriptor: xca-fuzz"                           --password pass:pass --print pass.p12
check template      "Type: XCA Template"                        --print CA.xca
check curves        "prime256v1"                                     --list-curves

emit_ctrf "qtest+xca-cli" "$passed" "$failed" "$skipped"
