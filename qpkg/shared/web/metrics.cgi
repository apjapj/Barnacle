#!/bin/sh
# Prometheus metrics: GET /cgi-bin/qpkg/Barnacle/metrics.cgi?token=<METRICS_TOKEN>  (or a QTS admin session)
. "$(dirname "$0")/common.sh"
if ! token_ok; then printf 'Status: 403 Forbidden\r\nContent-Type: text/plain\r\n'; security_headers; printf '\r\nforbidden\n'; exit 0; fi
printf 'Content-Type: text/plain; version=0.0.4\r\nCache-Control: no-store\r\n'; security_headers; printf '\r\n'
f=$QPKG_ROOT/run/metrics.prom
if [ -f "$f" ] && [ $(( $(now) - $(stat -c %Y "$f") )) -lt 1200 ]; then cat "$f"; else $R/health.sh metrics; fi
