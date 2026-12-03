#!/bin/sh
# Status page and actions. Viewing and actions both need a QTS administrator session.
. "$(dirname "$0")/common.sh"
# session only from the QTS cookie (never from the URL, where it would leak into logs)
SID=$(cookie NAS_SID)
if ! qts_admin "$SID"; then
    printf 'Status: 403 Forbidden\r\nContent-Type: text/html\r\n'; security_headers; printf '\r\n'
    echo "<html><body style='font-family:sans-serif'><h3>Barnacle</h3><p>Please sign in to QTS as an administrator, then open this page from App Center.</p></body></html>"
    exit 0
fi
msg=""
if [ "${REQUEST_METHOD:-GET}" = POST ]; then
    body=$(head -c "${CONTENT_LENGTH:-0}")
    a=$(param action "$body"); arg=$(param arg "$body" | tr -cd '0-9a-f' | cut -c1-32)
    if [ "$(param csrf "$body")" != "$(csrf_token "$SID")" ]; then msg="Request refused (form expired, please reload the page)."
    else case $a in
        scan)        if pid_alive $QPKG_ROOT/run/scan.lock/pid; then msg="A scan is already running."
                     else ( $R/barnacle.sh scan >/dev/null 2>&1 & ); msg="Weekly-tier scan started."; fi;;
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
# health.sh vars only emits validated key=value lines; set them without eval
while IFS= read -r line; do case $line in [a-z]*=*) export "$line";; esac; done <<EOF
$($R/health.sh vars)
EOF
ts(){ [ "${1:-0}" -gt 0 ] 2>/dev/null && date -d "@$1" '+%F %H:%M' || echo never; }
badge(){ case $1 in ok) c=ok;; warn) c=warn;; *) c=bad;; esac; echo "<span class='b $c'>$2</span>"; }
# btn <action> <label> [arg] [tooltip]
CSRF=$(csrf_token "$SID")
btn(){ echo "<form method=post style='display:inline'><input type=hidden name=csrf value='$CSRF'><input type=hidden name=action value='$1'><input type=hidden name=arg value='$(echo "${3:-}" | html)'><button title='$(echo "${4:-}" | html)'>$2</button></form>"; }
printf 'Content-Type: text/html; charset=utf-8\r\nCache-Control: no-store\r\n'; security_headers; printf '\r\n'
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
[ "$canary_tripped" = 1 ] && echo "<div class=msg style='border-color:var(--bad)'><b>Ransomware canary tripped.</b><pre>$(tail -5 $QPKG_ROOT/canary/tripped | html)</pre>$(btn rearm 'Re-arm canaries' '' 'After checking it was a false alarm: put fresh canary files in every share and start watching again') $( [ -f $QPKG_ROOT/canary/sharing-stopped ] && btn resume 'Resume file sharing' '' 'Restart SMB, AFP, NFS and FTP, which were stopped by the ransomware alarm')</div>"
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
</table><p>$(btn update 'Update signatures' '' 'Download the latest official ClamAV signatures now (normally automatic every 2 hours)') $(btn sigs 'Update extra signatures' '' 'Download the YARA Forge and SaneSecurity signatures now (normally automatic every 6 hours)')</p></div>
<div class=card><h2>Scans</h2><table>
<tr><td>Weekly</td><td>$( if [ "${scan_weekly_last:-0}" -gt 0 ]; then echo "$(ts $scan_weekly_last), ${scan_weekly_files:-0} files, $( [ "${scan_weekly_infected:-0}" -gt 0 ] && badge bad "$scan_weekly_infected infected" || badge ok clean)"; else echo "not run yet ($(echo "${SCAN_SCHEDULE:-}" | awk '{printf "%s:%s", $2, ($1<10?"0"$1:$1)}') $( [ "$(echo "${SCAN_SCHEDULE:-}" | awk '{print $5}')" = 0 ] && echo Sundays))"; fi)</td></tr>
<tr><td>Monthly</td><td>$(ts $scan_monthly_last)$( [ "${scan_monthly_infected:-0}" -gt 0 ] && echo ", $(badge bad "$scan_monthly_infected infected")")</td></tr>
<tr><td>Manual</td><td>$(ts $scan_manual_last)</td></tr>
<tr><td>Quarantine</td><td>$quarantine_files file(s)</td></tr>
</table><p>$(btn scan 'Run weekly scan now' '' 'Scan all shares in the weekly list now, in the background. This can take hours on large shares')</p></div>
<div class=card><h2>Integrity, ransomware &amp; settings</h2><table>
<tr><td>System files checked</td><td>$( if [ "${integrity_last:-0}" -gt "${integrity_baseline:-0}" ]; then ts $integrity_last; elif [ "${integrity_baseline:-0}" -gt 0 ]; then echo "baseline $(ts $integrity_baseline), first check at $(echo "${INTEGRITY_SCHEDULE:-15 4}" | awk '{printf "%s:%02d", $2, $1}')"; else echo never; fi)</td></tr>
<tr><td>Changes</td><td>$( [ $(( integrity_changes + integrity_state_changes )) -gt 0 ] && badge warn "$integrity_changes files, $integrity_state_changes state" || badge ok none)</td></tr>
<tr><td>Canaries</td><td>$canary_files files, $( [ "$canary_tripped" = 1 ] && badge bad TRIPPED || badge ok armed)</td></tr>
<tr><td>QTS settings check-up</td><td>$( [ "$posture_findings" -gt 0 ] && badge warn "$posture_findings findings" || badge ok "$posture_findings")</td></tr>
<tr><td>Failed logins 24 h</td><td>$login_failures_24h</td></tr>
<tr><td>Internet</td><td>$( [ "${net_failing_runs:-0}" -ge 2 ] && badge bad "problem" || badge ok "${net_reachable:-0}/${net_targets:-0} reachable")</td></tr>
<tr><td>Clock vs internet</td><td>$( [ "${clock_offset_seconds#-}" -gt 120 ] && badge warn "${clock_offset_seconds}s off" || echo "${clock_offset_seconds}s")</td></tr>
<tr><td>QNAP advisories (90 d)</td><td>$( [ "${advisories_exploited:-0}" -gt 0 ] && badge bad "$advisories_exploited exploited" ) $( [ "${advisories_relevant:-0}" -gt 0 ] && badge warn "$advisories_relevant relevant" || badge ok none)</td></tr>
</table><p>$(btn integrity 'Check system files' '' 'Integrity watchdog: compare system files, crontab, autorun.sh, apps, users and open ports with the baseline (takes a few seconds)') $(btn accept 'Accept changes as normal' '' 'Record the current state as the new baseline, after a firmware or app update or a change you made yourself') $(btn posture 'Check QTS settings' '' 'Security check-up: look for risky QTS settings such as UPnP, SMB 1, Telnet or the default admin account')</p></div>
</div>
H
i=$(ls -1t $QPKG_ROOT/log/integrity-*.log 2>/dev/null | head -1)
if [ -n "$i" ] && [ $(( integrity_changes + integrity_state_changes )) -gt 0 ]; then
    echo "<div class=card style='margin-top:12px'><h2>Integrity changes</h2><pre>$( { sed -n '/== State differences/,/== File changes/p' "$i" | grep -E '^[<>]|^[0-9]'; grep -E '^[fdl][^:]*: /' "$i"; } | head -60 | html)</pre></div>"
fi
A=$QPKG_ROOT/run/advisories/relevant
if [ -s "$A" ]; then
    echo "<div class=card style='margin-top:12px'><h2>QNAP security advisories that mention QTS or an installed app</h2><table>"
    sort -r "$A" | head -12 | while IFS='|' read -r d src id sev sum; do
        case $id in CVE-*) u="https://nvd.nist.gov/vuln/detail/$id";; VU#*) u="https://kb.cert.org/vuls/id/${id#VU#}/";; *) u="";; esac
        case $sev in EXPLOITED|CRITICAL) b=$(badge bad "$sev");; HIGH) b=$(badge warn "$sev");; *) b="$(echo "$sev" | html)";; esac
        echo "<tr><td>$(echo "$d" | html)<br><a href='$(echo "$u" | html)' target=_blank rel=noopener style='color:inherit'>$(echo "$id" | html)</a> $b</td><td><small>$(echo "$sum" | html)</small></td></tr>"
    done
    echo "</table><p><small>Matching is by name: check whether each item applies to your model and version. Sources: CISA KEV, NVD (CVEs published by QNAP), CERT/CC.</small></p></div>"
fi
p=$(ls -1t $QPKG_ROOT/log/posture-*.log 2>/dev/null | head -1)
[ -n "$p" ] && [ "$posture_findings" -gt 0 ] && echo "<div class=card style='margin-top:12px'><h2>QTS settings check-up</h2><pre>$(sed 1d "$p" | html)</pre></div>"
if ls -d $QPKG_ROOT/quarantine/.meta/*/ >/dev/null 2>&1; then
    echo "<div class=card style='margin-top:12px'><h2>Quarantine</h2><table>"
    for m in $QPKG_ROOT/quarantine/.meta/*/; do
        m=${m%/}; id=${m##*/}
        case $id in *[!0-9a-f]*) continue;; esac
        echo "<tr><td>$( [ -s "$m/orig" ] && sed 's/[[:cntrl:]]/?/g' "$m/orig" | html || echo "(origin unknown) $(html < "$m/qname")")<br><small>$( { cat "$m/sig"; printf ', '; cat "$m/date"; } | html)</small></td><td>$(btn release Restore "$id" 'Move the file back to where it was found') $(btn delete Delete "$id" 'Delete the quarantined file permanently')</td></tr>"
    done
    echo "</table></div>"
fi
echo "<div class=card style='margin-top:12px'><h2>Recent events</h2><pre>$(tail -40 $QPKG_ROOT/log/barnacle.log | tac 2>/dev/null | html || tail -40 $QPKG_ROOT/log/barnacle.log | html)</pre>"
iport=$(ps 2>/dev/null | grep '[_]thttpd_' | grep -o -- '-p [0-9]*' | head -1 | cut -d' ' -f2)
echo "<p><small>App Center repository URL (App Center &gt; Settings &gt; App Repository): <code>http://127.0.0.1:${iport:-58080}/cgi-bin/qpkg/Barnacle/repo.cgi</code></small></p>"
echo "<p>$(btn notifytest 'Send test notification' '' 'Send a test message to every notification channel set up in notify.conf') <a style='color:var(--mut)' href='metrics.cgi'>metrics</a> · <a style='color:var(--mut)' href='status.cgi'>status.json</a></p></div>"
echo "</main></body></html>"
