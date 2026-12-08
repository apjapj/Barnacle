#!/bin/sh
# Barnacle test suite. Needs no NAS and no root: the scripts run from qpkg/shared with
# BARNACLE_DIR pointing there, QPKG_ROOT in a temporary folder, and fake QTS/NUT commands from
# tests/fake-bin first in PATH. Run with the shell QTS uses where possible (bash 3.2):
#   sh tests/run-tests.sh            all tests
#   sh tests/run-tests.sh ups        only tests/t-ups.sh
T=$(cd "$(dirname "$0")" && pwd)
BARNACLE_DIR=$(cd "$T/../qpkg/shared" && pwd); export BARNACLE_DIR
export PATH="$T/fake-bin:$PATH"
FIX=$T/fixtures
pass=0; fail=0; failed=""

setup(){ # fresh QPKG_ROOT and no fakes left over from the previous test
    W=$(mktemp -d "${TMPDIR:-/tmp}/barnacle-test.XXXXXX")
    mkdir -p "$W/log" "$W/run" "$W/etc"
    export QPKG_ROOT="$W"
    unset FAKE_UPS_NAME FAKE_UPSC FAKE_CONNLOG CONNLOG_TRUSTED_CLIENTS BARNACLE_ETC FAKE_THROTTLED FAKE_TEMP FAKE_SYSTMP FAKE_CPUTMP FAKE_FANS BACKUP_SCHEDULE
    printf "boot-1\n" > "$W/boot_id"; export BARNACLE_BOOT_ID_FILE="$W/boot_id"
    for v in $(env | sed -n 's/^\(FAKE_CFG_[A-Z0-9_]*\)=.*/\1/p'); do unset "$v"; done
}
teardown(){ rm -rf "$W"; }
alerts(){ cat "$W/log/barnacle.log" 2>/dev/null; }

ok(){ pass=$((pass+1)); }
no(){ fail=$((fail+1)); failed="$failed\n  $CUR: $*"; echo "  FAIL $CUR: $*"; }
eq(){ [ "$1" = "$2" ] && ok || no "$3: expected [$2], got [$1]"; }
has(){ case $1 in *"$2"*) ok;; *) no "$3: [$2] not in [$(echo "$1" | head -c 300)]";; esac; }
hasnt(){ case $1 in *"$2"*) no "$3: [$2] should not be in output";; *) ok;; esac; }

for f in "$T"/t-*.sh; do
    n=${f##*/t-}; n=${n%.sh}
    [ -n "${1:-}" ] && [ "$1" != "$n" ] && continue
    echo "== $n"
    # shellcheck disable=SC1090  # the test files
    . "$f"
done
printf '\n%s passed, %s failed\n' "$pass" "$fail"
[ "$fail" -eq 0 ] || { printf "Failures:$failed\n"; exit 1; }
