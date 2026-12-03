#!/bin/sh
# Package relay for App Center on QTS 4.x (see repo.cgi): GET pkg.cgi?v=<version>
# Downloads Barnacle_<version>.qpkg and SHA256SUMS from the GitHub release with Barnacle's curl,
# verifies the checksum, keeps the verified file (so repeated requests do not re-download), and
# sends it. Nothing is sent unless the checksum matches.
. "$(dirname "$0")/common.sh"
v=$(param v "${QUERY_STRING:-}")
case $v in ''|*[!0-9.]*|.*|*..*) printf 'Status: 400 Bad Request\r\nContent-Type: text/plain\r\n\r\nbad version\n'; exit 0;; esac
REL=${REPO_RELEASES_URL:-https://github.com/apjapj/Barnacle/releases/download}
C=$QPKG_ROOT/run/repo; mkdir -p "$C"
p=$C/Barnacle_$v.qpkg
if [ ! -s "$p" ]; then
    L=$C/dl.lock
    [ -d "$L" ] && [ $(( $(date +%s) - $(stat -c %Y "$L") )) -gt 900 ] && rmdir "$L" 2>/dev/null
    mkdir "$L" 2>/dev/null || { printf 'Status: 503 Service Unavailable\r\nContent-Type: text/plain\r\nRetry-After: 60\r\n\r\ndownload in progress\n'; exit 0; }
    CU="$R/bin/curl -fsSL --proto =https --proto-redir =https --max-filesize 200000000 -m 600"
    ok=0
    if $CU -o "$p.part" "$REL/v$v/Barnacle_$v.qpkg" 2>/dev/null && $CU -o "$C/SHA256SUMS.$v" "$REL/v$v/SHA256SUMS" 2>/dev/null; then
        want=$(awk -v n="Barnacle_$v.qpkg" '$2==n{print $1}' "$C/SHA256SUMS.$v")
        have=$(sha256sum "$p.part" | cut -d' ' -f1)
        if [ -n "$want" ] && [ "$want" = "$have" ]; then mv "$p.part" "$p"; ok=1
        # a release that exists but does not match its own checksum list deserves an alert
        else alert update-failed "App Center package relay: Barnacle $v does not match its published SHA256SUMS; not served"; fi
    fi
    rm -f "$p.part" "$C/SHA256SUMS.$v"; rmdir "$L" 2>/dev/null
    if [ $ok != 1 ]; then
        printf 'Status: 502 Bad Gateway\r\nContent-Type: text/plain\r\n\r\ndownload or checksum failed\n'; exit 0
    fi
    # keep only the two newest verified packages
    ls -1t $C/Barnacle_*.qpkg 2>/dev/null | tail -n +3 | xargs rm -f
fi
printf 'Content-Type: application/octet-stream\r\nContent-Disposition: attachment; filename="Barnacle_%s.qpkg"\r\nContent-Length: %s\r\n' "$v" "$(wc -c < "$p")"
security_headers; printf '\r\n'
cat "$p"
