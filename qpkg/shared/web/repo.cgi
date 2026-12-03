#!/bin/sh
# App Center repository feed, relayed for QTS 4.x.
# QTS downloads feeds with its own 2016-era wget, which cannot speak to GitHub (TLS too old).
# This page fetches the feed with Barnacle's curl, caches it for an hour, and points the package
# download at pkg.cgi on the NAS's internal web server. Add this URL in App Center > Settings >
# App Repository:   http://127.0.0.1:<internal port>/cgi-bin/qpkg/Barnacle/repo.cgi
. "$(dirname "$0")/common.sh"
FEED_URL=${REPO_FEED_URL:-https://raw.githubusercontent.com/apjapj/Barnacle/main/repo/barnacle.xml}
C=$QPKG_ROOT/run/repo; mkdir -p "$C"
f=$C/feed.xml
if [ ! -s "$f" ] || [ $(( $(date +%s) - $(stat -c %Y "$f") )) -gt 3600 ]; then
    $R/bin/curl -fsSL --proto =https --proto-redir =https --max-filesize 1000000 -m 30 -o "$f.new" "$FEED_URL" 2>/dev/null \
        && grep -q '<plugins>' "$f.new" && mv "$f.new" "$f"
    rm -f "$f.new"
fi
[ -s "$f" ] || { printf 'Status: 502 Bad Gateway\r\nContent-Type: text/plain\r\n\r\nfeed not available\n'; exit 0; }
port=$(ps 2>/dev/null | grep '[_]thttpd_' | grep -o -- '-p [0-9]*' | head -1 | cut -d' ' -f2)
printf 'Content-Type: text/xml; charset=utf-8\r\nCache-Control: no-store\r\n'; security_headers; printf '\r\n'
# rewrite GitHub release downloads to the local relay (version only: digits and dots)
sed -E "s#https://github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+/releases/download/v([0-9.]+)/[A-Za-z0-9_.-]+\.qpkg#http://127.0.0.1:${port:-58080}/cgi-bin/qpkg/Barnacle/pkg.cgi?v=\1#g" "$f"
