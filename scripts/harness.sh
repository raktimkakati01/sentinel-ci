#!/usr/bin/env bash
# Sentinel CI quality harness ("loop engineering"):
#   build -> lint -> unit/integration/e2e tests -> CLI smoke -> dogfood scan, repeated by `make loop`
# until every check is green. Exit 0 only when ALL checks pass.
set -u
cd "$(dirname "$0")/.."
BIN=./target/debug/sentinel
fail=0
step() { printf '\n\033[1;32m▶ %s\033[0m\n' "$1"; }
check() { local name="$1"; shift; if "$@" >/tmp/sentinel-harness.log 2>&1; then printf '  ✓ %s\n' "$name"; else printf '  ✗ %s\n' "$name"; tail -25 /tmp/sentinel-harness.log | sed 's/^/      /'; fail=1; fi; }
expect_exit() { local want="$1" name="$2"; shift 2; "$@" >/tmp/sentinel-harness.log 2>&1; local got=$?; if [ "$got" = "$want" ]; then printf '  ✓ %s (exit %s)\n' "$name" "$got"; else printf '  ✗ %s (wanted exit %s, got %s)\n' "$name" "$want" "$got"; fail=1; fi; }

step "build";   check "cargo build (no warnings)" bash -c 'cargo build 2>&1 | tee /dev/stderr | grep -q "^warning" && exit 1 || exit 0'
step "lint";    check "cargo clippy" cargo clippy --all-targets -- -D warnings
step "tests";   check "cargo test (scanner + engine + e2e harness)" cargo test
step "web";     check "dashboard JS syntax" node --check web/app.js
step "cli smoke"
for f in examples/*.yml; do check "validate $f" $BIN validate "$f"; done
expect_exit 0 "scan clean-app passes the gate"  $BIN scan tests/fixtures/clean-app
expect_exit 1 "scan vuln-app fails the gate"    $BIN scan tests/fixtures/vuln-app
step "dogfood"; expect_exit 0 "Sentinel scans its own source clean" $BIN scan .
echo
if [ $fail = 0 ]; then printf '\033[1;32mHARNESS GREEN\033[0m\n'; else printf '\033[1;31mHARNESS RED\033[0m\n'; fi
exit $fail
