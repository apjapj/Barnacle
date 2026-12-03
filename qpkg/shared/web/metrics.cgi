#!/bin/sh
# Prometheus metrics: GET /cgi-bin/qpkg/Barnacle/metrics.cgi[?token=...]
. "$(dirname "$0")/common.sh"
if ! token_ok; then printf 'Status: 403 Forbidden\r\nContent-Type: text/plain\r\n\r\nforbidden\n'; exit 0; fi
printf 'Content-Type: text/plain; version=0.0.4\r\n\r\n'
f=$QPKG_ROOT/run/metrics.prom
if [ -f "$f" ] && [ $(( $(now) - $(stat -c %Y "$f") )) -lt 1200 ]; then cat "$f"; else $R/health.sh metrics; fi
