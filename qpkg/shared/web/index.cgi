#!/bin/sh
# Status page and actions. Viewing and actions both need a QTS administrator session.
. "$(dirname "$0")/common.sh"
SID=$(cookie NAS_SID); [ -n "$SID" ] || SID=$(param sid "${QUERY_STRING:-}")
if ! qts_admin "$SID"; then
    printf 'Status: 403 Forbidden\r\nContent-Type: text/html\r\n\r\n'
    echo "<html><body style='font-family:sans-serif'><h3>Barnacle</h3><p>Please sign in to QTS as an administrator, then open this page from App Center.</p></body></html>"
    exit 0
fi
msg=""
if [ "${REQUEST_METHOD:-GET}" = POST ]; then
    body=$(head -c "${CONTENT_LENGTH:-0}")
    a=$(param action "$body"); arg=$(param arg "$body")
    if [ "$(param sid "$body")" != "$SID" ]; then msg="Request refused (session mismatch)."
    else case $a in
        scan)        ( $R/barnacle.sh scan >/dev/null 2>&1 & ); msg="Weekly-tier scan started.";;
        sigs)        ( $R/sigs.sh >/dev/null 2>&1 & ); msg="Extra signature update started.";;
        update)      ( $R/bin/freshclam --stdout --foreground >/dev/null 2>&1 & ); msg="Signature update started.";;
        integrity)   $R/guard.sh check >/dev/null 2>&1; msg="Integrity check done.";;
        accept)      $R/guard.sh accept >/dev/null 2>&1; msg="Current state recorded as the integrity baseline.";;
        posture)     $R/posture.sh >/dev/null 2>&1; msg="Security check-up done.";;
        rearm)       $R/canary.sh rearm >/dev/null 2>&1; msg="Canaries re-armed.";;
        resume)      $R/canary.sh resume >/dev/null 2>&1; msg="File sharing resumed and canaries re-armed.";;
        notifytest)  $R/notify.sh test >/dev/null 2>&1; msg="Test notification sent to all channels.";;
        release)     msg=$($R/barnacle.sh quarantine release "$arg" 2>&1);;
        delete)      msg=$($R/barnacle.sh quarantine delete "$arg" 2>&1);;
        *) msg="Unknown action.";;
    esac; alert service "status page: $a${arg:+ $arg} by admin from ${REMOTE_ADDR:-?}" ; fi
fi
eval "$($R/health.sh vars | sed "s/'/'\\\\''/g; s/^\([a-z0-9_]*\)=\(.*\)$/\1='\2'/")"
ts(){ [ "${1:-0}" -gt 0 ] 2>/dev/null && date -d "@$1" '+%F %H:%M' || echo never; }
badge(){ case $1 in ok) c=ok;; warn) c=warn;; *) c=bad;; esac; echo "<span class='b $c'>$2</span>"; }
btn(){ echo "<form method=post style='display:inline'><input type=hidden name=sid value='$SID'><input type=hidden name=action value='$1'><input type=hidden name=arg value='$(echo "${3:-}" | html)'><button>$2</button></form>"; }
printf 'Content-Type: text/html; charset=utf-8\r\nCache-Control: no-store\r\n\r\n'
cat <<H
<!doctype html><html><head><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1"><title>Barnacle – $(hostname)</title>
<style>
:root{--bg:#f6f7f9;--card:#fff;--fg:#1c1f24;--mut:#5d6570;--line:#e1e4e8;--ok:#1f883d;--warn:#b07b00;--bad:#cf222e}
@media (prefers-color-scheme:dark){:root{--bg:#14161a;--card:#1d2026;--fg:#e6e8eb;--mut:#9aa3ad;--line:#2d3139;--ok:#3fb950;--warn:#d29922;--bad:#f85149}}
body{margin:0;background:var(--bg);color:var(--fg);font:14px/1.45 system-ui,sans-serif}
main{max-width:1000px;margin:0 auto;padding:16px}h1{font-size:20px;margin:4px 0 12px}h2{font-size:15px;margin:0 0 8px}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(280px,1fr));gap:12px}
.card{background:var(--card);border:1px solid var(--line);border-radius:8px;padding:12px 14px}
table{width:100%;border-collapse:collapse}td{padding:3px 0;vertical-align:top}td:first-child{color:var(--mut);width:48%}
.b{display:inline-block;padding:1px 8px;border-radius:10px;font-size:12px;font-weight:600;color:#fff}.ok{background:var(--ok)}.warn{background:var(--warn)}.bad{background:var(--bad)}
button{font:inherit;padding:4px 10px;margin:2px 4px 2px 0;border:1px solid var(--line);border-radius:6px;background:var(--bg);color:var(--fg);cursor:pointer}
pre{white-space:pre-wrap;font-size:12px;max-height:320px;overflow:auto;margin:0}.msg{padding:8px 12px;border-radius:6px;background:var(--card);border-left:4px solid var(--ok);margin-bottom:12px}
</style></head><body><main>
<h1>Barnacle on $(hostname) <small style="color:var(--mut);font-weight:normal">$barnacle_version · ClamAV $version</small></h1>
H
[ -n "$msg" ] && echo "<div class=msg>$(echo "$msg" | html)</div>"
[ "$canary_tripped" = 1 ] && echo "<div class=msg style='border-color:var(--bad)'><b>Ransomware canary tripped.</b><pre>$(tail -5 $QPKG_ROOT/canary/tripped | html)</pre>$(btn rearm 'Re-arm canaries') $( [ -f $QPKG_ROOT/canary/sharing-stopped ] && btn resume 'Resume file sharing')</div>"
cat <<H
<div class=grid>
<div class=card><h2>Engine</h2><table>
<tr><td>clamd</td><td>$( [ "$clamd_up" = 1 ] && badge ok running || badge bad down)</td></tr>
<tr><td>freshclam</td><td>$( [ "$freshclam_up" = 1 ] && badge ok running || badge bad down)</td></tr>
<tr><td>Signatures</td><td>daily $db_daily_version, $(( db_age_seconds / 3600 )) h old $( [ "$db_age_seconds" -gt 259200 ] && badge bad stale)</td></tr>
<tr><td>Extra signatures</td><td>$extra_sigs_files sources$( [ "$extra_sigs_age_seconds" -ge 0 ] && echo ", YARA $(( extra_sigs_age_seconds / 86400 )) d old")</td></tr>
<tr><td>clamd memory</td><td>$(( clamd_rss_bytes / 1048576 )) MB</td></tr>
<tr><td>Free space</td><td>$(( disk_free_bytes / 1073741824 )) GB</td></tr>
$( [ -n "$update_available" ] && echo "<tr><td>Update</td><td>$(badge warn "$update_available available")</td></tr>")
</table><p>$(btn update 'Update signatures') $(btn sigs 'Update extra signatures')</p></div>
<div class=card><h2>Scans</h2><table>
<tr><td>Weekly</td><td>$(ts $scan_weekly_last), ${scan_weekly_files:-0} files, $( [ "${scan_weekly_infected:-0}" -gt 0 ] && badge bad "$scan_weekly_infected infected" || badge ok clean)</td></tr>
<tr><td>Monthly</td><td>$(ts $scan_monthly_last)$( [ "${scan_monthly_infected:-0}" -gt 0 ] && echo ", $(badge bad "$scan_monthly_infected infected")")</td></tr>
<tr><td>Manual</td><td>$(ts $scan_manual_last)</td></tr>
<tr><td>Quarantine</td><td>$quarantine_files file(s)</td></tr>
</table><p>$(btn scan 'Run weekly scan now')</p></div>
<div class=card><h2>Integrity &amp; ransomware</h2><table>
<tr><td>Last check</td><td>$(ts $integrity_last)</td></tr>
<tr><td>Changes</td><td>$( [ $(( integrity_changes + integrity_state_changes )) -gt 0 ] && badge warn "$integrity_changes files, $integrity_state_changes state" || badge ok none)</td></tr>
<tr><td>Canaries</td><td>$canary_files files, $( [ "$canary_tripped" = 1 ] && badge bad TRIPPED || badge ok armed)</td></tr>
<tr><td>Security check-up</td><td>$( [ "$posture_findings" -gt 0 ] && badge warn "$posture_findings findings" || badge ok "$posture_findings")</td></tr>
<tr><td>Failed logins 24 h</td><td>$login_failures_24h</td></tr>
</table><p>$(btn integrity 'Check now') $(btn accept 'Accept current state') $(btn posture 'Run check-up')</p></div>
</div>
H
i=$(ls -1t $QPKG_ROOT/log/integrity-*.log 2>/dev/null | head -1)
if [ -n "$i" ] && [ $(( integrity_changes + integrity_state_changes )) -gt 0 ]; then
    echo "<div class=card style='margin-top:12px'><h2>Integrity changes</h2><pre>$( { sed -n '/== State differences/,/== File changes/p' "$i" | grep -E '^[<>]|^[0-9]'; grep -E '^[fdl][^:]*: /' "$i"; } | head -60 | html)</pre></div>"
fi
p=$(ls -1t $QPKG_ROOT/log/posture-*.log 2>/dev/null | head -1)
[ -n "$p" ] && [ "$posture_findings" -gt 0 ] && echo "<div class=card style='margin-top:12px'><h2>Security check-up</h2><pre>$(sed 1d "$p" | html)</pre></div>"
if [ -s $QPKG_ROOT/quarantine/index ]; then
    echo "<div class=card style='margin-top:12px'><h2>Quarantine</h2><table>"
    while IFS='|' read -r id d orig sig q; do
        echo "<tr><td>$(echo "$orig" | html)<br><small>$(echo "$sig, $d" | html)</small></td><td>$(btn release Restore "$id") $(btn delete Delete "$id")</td></tr>"
    done < $QPKG_ROOT/quarantine/index
    echo "</table></div>"
fi
echo "<div class=card style='margin-top:12px'><h2>Recent events</h2><pre>$(tail -40 $QPKG_ROOT/log/barnacle.log | tac 2>/dev/null | html || tail -40 $QPKG_ROOT/log/barnacle.log | html)</pre>"
echo "<p>$(btn notifytest 'Send test notification') <a style='color:var(--mut)' href='metrics.cgi'>metrics</a> · <a style='color:var(--mut)' href='status.cgi'>status.json</a></p></div>"
echo "</main></body></html>"
