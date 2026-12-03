#!/bin/sh
# Status as JSON (for Home Assistant REST sensors, Uptime Kuma keyword monitors, scripts):
# GET /cgi-bin/qpkg/Barnacle/status.cgi  (?token=<METRICS_TOKEN> or a QTS admin session)
. "$(dirname "$0")/common.sh"
if ! token_ok; then printf 'Status: 403 Forbidden\r\nContent-Type: application/json\r\n'; security_headers; printf '\r\n{"error":"forbidden"}\n'; exit 0; fi
printf 'Content-Type: application/json\r\nCache-Control: no-store\r\n'; security_headers; printf '\r\n'
$R/health.sh vars | awk -F= -v h="$(hostname)" 'BEGIN{printf "{\"host\":\"%s\"", h}
    {k=$1; v=substr($0, length(k)+2); if (v ~ /^-?[0-9]+$/) printf ",\"%s\":%s", k, v; else {gsub(/"/,"\\\"",v); printf ",\"%s\":\"%s\"", k, v}}
    END{print "}"}'
