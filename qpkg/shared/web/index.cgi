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
# background jobs started here leave run/ui/<action>.pid so their button greys out until they finish
UI=$QPKG_ROOT/run/ui
busy(){ case $1 in scan) pid_alive $QPKG_ROOT/run/scan.lock/pid;; *) pid_alive "$UI/$1.pid";; esac; }
launch(){ n=$1; shift; mkdir -p "$UI"; ( sh -c 'echo $$ > "$0"; exec "$@"' "$UI/$n.pid" "$@" >/dev/null 2>&1 & ); }
msg=""
if [ "${REQUEST_METHOD:-GET}" = POST ]; then
    body=$(head -c "${CONTENT_LENGTH:-0}")
    a=$(param action "$body"); arg=$(param arg "$body" | tr -cd '0-9a-f' | cut -c1-32)
    if [ "$(param csrf "$body")" != "$(csrf_token "$SID")" ]; then msg="Request refused (form expired, please reload the page)."
    elif busy "$a"; then msg="That is still running from an earlier press; the button comes back when it finishes."
    else case $a in
        scan)        launch scan $R/barnacle.sh scan; msg="Weekly-tier scan started.";;
        sigs)        launch sigs $R/sigs.sh; msg="Extra signature update started.";;
        update)      launch update $R/bin/freshclam --stdout --foreground; msg="Signature update started.";;
        integrity)   $R/guard.sh check >/dev/null 2>&1; msg="Integrity check done.";;
        accept)      $R/guard.sh accept >/dev/null 2>&1; msg="Current state recorded as the integrity baseline.";;
        acceptupdate) $R/guard.sh check >/dev/null 2>&1; $R/guard.sh accept >/dev/null 2>&1; msg="Changes from the Barnacle update accepted; the integrity baseline is renewed.";;
        posture)     $R/posture.sh >/dev/null 2>&1; msg="Security check-up done.";;
        disks)       $R/diskhealth.sh check >/dev/null 2>&1; msg="Disk check done.";;
        yara)        launch yara $R/yarascan.sh check; msg="YARA check started (new and changed files); results appear here when it finishes.";;
        disktest)    $R/diskhealth.sh test short >/dev/null 2>&1; msg="Short self-test started on all disks; results in a few minutes.";;
        exposure)    $R/exposure.sh check >/dev/null 2>&1; $R/posture.sh >/dev/null 2>&1; msg="Internet exposure check done.";;
        rearm)       $R/canary.sh rearm >/dev/null 2>&1; msg="Canaries re-armed.";;
        resume)      $R/canary.sh resume >/dev/null 2>&1; msg="File sharing resumed and canaries re-armed.";;
        notifytest)  $R/notify.sh test >/dev/null 2>&1; msg="Test notification sent to all channels.";;
        release)     msg=$($R/barnacle.sh quarantine release "$arg" 2>&1);;
        delete)      msg=$($R/barnacle.sh quarantine delete "$arg" 2>&1);;
        *) msg="Unknown action.";;
    esac; alert service "status page: $a${arg:+ $arg} by admin from ${REMOTE_ADDR:-?}" ; fi
fi
# health.sh vars only emits validated key=value lines; set them without eval
# shellcheck disable=SC2163  # export name=value from data on purpose: never eval
while IFS= read -r line; do case $line in [a-z]*=*) export "$line";; esac; done <<EOF
$($R/health.sh vars)
EOF
# when <cron schedule>: "Sun 02:30", "1st 03:30", "daily 04:15"
when(){ echo "$1" | awk '{m=$1; h=$2; d=$3; w=$5; t=sprintf("%02d:%02d", h, m)
    split("Sun Mon Tue Wed Thu Fri Sat", W, " ")
    if (w != "*" && w ~ /^[0-6]$/) print W[w+1] " " t; else if (d != "*") print (d==1?"1st":d) " " t; else print "daily " t}'; }
ts(){ [ "${1:-0}" -gt 0 ] 2>/dev/null && date -d "@$1" '+%F %H:%M' || echo never; }
badge(){ case $1 in ok) c=ok;; warn) c=warn;; *) c=bad;; esac; echo "<span class='b $c'>$2</span>"; }
# btn <action> <label> [arg] [tooltip]
CSRF=$(csrf_token "$SID")
btn(){ if busy "$1"; then echo "<button disabled title='Still running; this comes back when it finishes (reload the page)'>$2 &ndash; running&hellip;</button>"; return; fi
    echo "<form method=post style='display:inline'><input type=hidden name=csrf value='$CSRF'><input type=hidden name=action value='$1'><input type=hidden name=arg value='$(echo "${3:-}" | html)'><button title='$(echo "${4:-}" | html)'>$2</button></form>"; }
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
table{width:100%;border-collapse:collapse}td{padding:4px 0;vertical-align:top}
table.kv td:first-child{color:var(--mut);white-space:nowrap;width:1%;padding-right:16px}
table.kv td:last-child{overflow-wrap:anywhere}
table.list td{padding:6px 12px 6px 0;border-top:1px solid var(--line)} table.list td:first-child{width:34%;overflow-wrap:anywhere}
.b{white-space:nowrap;margin:1px 4px 1px 0}
.card p{display:flex;flex-wrap:wrap;gap:6px;margin:12px 0 0} .card p form{display:block} button{margin:0}
.b{display:inline-block;padding:1px 8px;border-radius:10px;font-size:12px;font-weight:600;color:#fff}.ok{background:var(--ok)}.warn{background:var(--warn)}.bad{background:var(--bad)}
button{font:inherit;padding:4px 10px;margin:2px 4px 2px 0;border:1px solid var(--line);border-radius:6px;background:var(--bg);color:var(--fg);cursor:pointer} button:disabled{opacity:.5;cursor:not-allowed}
pre{white-space:pre-wrap;font-size:12px;max-height:320px;overflow:auto;margin:0}.msg{padding:8px 12px;border-radius:6px;background:var(--card);border-left:4px solid var(--ok);margin-bottom:12px}
</style></head><body><main>
<h1>Barnacle on $(hostname) <small style="color:var(--mut);font-weight:normal">$barnacle_version · ClamAV $version</small></h1>
H
[ -n "$msg" ] && echo "<div class=msg>$(echo "$msg" | html)</div>"
UP=$QPKG_ROOT/integrity/update-pending
if [ -f "$UP" ]; then
    uv=$(sed -n 's/^version=//p' "$UP" | tr -cd '0-9.'); fv=$(sed -n 's/^from=//p' "$UP" | tr -cd '0-9.')
    echo "<div class=msg style='border-color:var(--warn)'><b>Barnacle was updated${fv:+ from $fv} to $uv.</b> The update changed QTS's app list (its own entry in <code>qpkg.conf</code>) and Barnacle's snapshot of installed apps. Please confirm, so the integrity watchdog uses the new state as its baseline. Until then the nightly check reports these changes as information and warns only about anything else.<p>$(btn acceptupdate 'Accept update changes' '' 'Run an integrity check, then record the current state as the new baseline') <a href='export.cgi?what=integrity&amp;format=txt'>Review the latest integrity report</a> · $(btn integrity 'Check system files now' '' 'Run the integrity check now so the report is up to date')</p></div>"
fi
[ "$canary_tripped" = 1 ] && echo "<div class=msg style='border-color:var(--bad)'><b>Ransomware canary tripped.</b><pre>$(tail -5 $QPKG_ROOT/canary/tripped | html)</pre>$(btn rearm 'Re-arm canaries' '' 'After checking it was a false alarm: put fresh canary files in every share and start watching again') $( [ -f $QPKG_ROOT/canary/sharing-stopped ] && btn resume 'Resume file sharing' '' 'Restart SMB, AFP, NFS and FTP, which were stopped by the ransomware alarm')</div>"
# Backups row: hidden when the check is switched off (BACKUP_SCHEDULE="")
backup_row(){
    [ "${backup_state:-none}" = off ] && return 0
    cat <<R
<tr><td>Backups</td><td>$(case ${backup_state:-none} in (none) echo "no backup app found";; (ok) badge ok "${backup_scheduled} scheduled, up to date";; (warning) badge warn "last run failed";; (error) badge bad "$( [ "$backup_hbs_running" = 0 ] && echo "HBS stopped" || echo "overdue")";; (*) badge warn "cannot read";; esac)$( [ "${backup_oldest_ok:-0}" -gt 0 ] && echo " <small style='color:var(--mut)'>oldest last good $(( ( $(date +%s) - backup_oldest_ok ) / 86400 )) d ago</small>")</td></tr>
R
}
cat <<H
<div class=grid>
<div class=card><h2>Engine</h2><table class=kv>
<tr><td>clamd</td><td>$( [ "$clamd_up" = 1 ] && badge ok running || badge bad down)</td></tr>
<tr><td>freshclam</td><td>$( [ "$freshclam_up" = 1 ] && badge ok running || badge bad down)</td></tr>
<tr><td>Signatures</td><td>daily $db_daily_version, $(( db_age_seconds / 3600 )) h old $( [ "$db_age_seconds" -gt 259200 ] && badge bad stale)</td></tr>
<tr><td>Extra signatures</td><td>$extra_sigs_files sources$( [ "$extra_sigs_age_seconds" -ge 0 ] && echo ", YARA $(( extra_sigs_age_seconds / 86400 )) d old")</td></tr>
<tr><td>ClamAV engine</td><td>$version $( if [ -n "$engine_latest" ]; then [ "$engine_security" = 1 ] && badge bad "$engine_latest available (security)" || badge warn "$engine_latest available"; elif [ "$engine_freshclam_outdated" = 1 ]; then badge warn "outdated (freshclam)"; else badge ok current; fi)</td></tr>
<tr><td>clamd memory</td><td>$(( clamd_rss_bytes / 1048576 )) MB</td></tr>
<tr><td>Free space</td><td>$(( disk_free_bytes / 1073741824 )) GB</td></tr>
$( [ -n "$update_available" ] && echo "<tr><td>Update</td><td>$(badge warn "$update_available available")</td></tr>")
</table><p>$(btn update 'Update signatures' '' 'Download the latest official ClamAV signatures now (normally automatic every 2 hours)') $(btn sigs 'Update extra signatures' '' 'Download the YARA Forge and SaneSecurity signatures now (normally automatic every 6 hours)')</p></div>
<div class=card><h2>Scans</h2><table class=kv>
<tr><td>Weekly</td><td>$( if pid_alive $QPKG_ROOT/run/scan.lock/pid; then echo "$(badge warn running) <small style='color:var(--mut)'>started $(ts "$(stat -c %Y "$QPKG_ROOT/run/scan.lock" 2>/dev/null || echo 0)")</small>"; elif [ "${scan_weekly_last:-0}" -gt 0 ]; then echo "$(ts "$scan_weekly_last"), $( [ "${scan_weekly_files:-0}" -gt 0 ] && echo "${scan_weekly_files} files, ")$( [ "${scan_weekly_duration_seconds:-0}" -gt 0 ] && echo "$(( scan_weekly_duration_seconds / 60 )) min, ")$( [ "${scan_weekly_infected:-0}" -gt 0 ] && badge bad "$scan_weekly_infected infected" || badge ok clean)"; else echo "not run yet ($(when "${SCAN_SCHEDULE:-30 2 * * 0}"))"; fi)</td></tr>
<tr><td>Monthly</td><td>$( [ "${scan_monthly_last:-0}" -gt 0 ] && ts $scan_monthly_last || echo "not run yet ($(when "${SCAN_MONTHLY_SCHEDULE:-30 3 1 * *}"))")$( [ "${scan_monthly_infected:-0}" -gt 0 ] && echo ", $(badge bad "$scan_monthly_infected infected")")</td></tr>
<tr><td>Manual</td><td>$(ts $scan_manual_last)</td></tr>
<tr><td>Quarantine</td><td>$quarantine_files file(s)</td></tr>
</table><p>$(btn scan 'Run weekly scan now' '' 'Scan all shares in the weekly list now, in the background. This can take hours on large shares')</p></div>
<div class=card><h2>Integrity, ransomware &amp; settings</h2><table class=kv>
<tr><td>System files</td><td>$( if [ "${integrity_last:-0}" -gt "${integrity_baseline:-0}" ]; then echo "checked $(ts $integrity_last)"; elif [ "${integrity_baseline:-0}" -gt 0 ]; then echo "baseline $(ts $integrity_baseline), first check $(when "${INTEGRITY_SCHEDULE:-15 4 * * *}" | sed 's/^daily //')"; else echo "not checked yet"; fi)</td></tr>
<tr><td>Changes</td><td>$( [ $(( integrity_changes + integrity_state_changes )) -gt 0 ] && badge warn "$integrity_changes files, $integrity_state_changes state" || badge ok none)</td></tr>
<tr><td>Canaries</td><td>$canary_files files, $( [ "$canary_tripped" = 1 ] && badge bad TRIPPED || badge ok armed)</td></tr>
<tr><td>QTS settings</td><td>$( if [ "$posture_findings" -gt 0 ]; then badge warn "$posture_findings findings"; elif [ "$posture_findings" -eq 0 ]; then badge ok "no findings"; else echo "not checked yet"; fi)</td></tr>
<tr><td>Failed logins (24 h)</td><td>$login_failures_24h</td></tr>
<tr><td>Internet</td><td>$( [ "${net_failing_runs:-0}" -ge 2 ] && badge bad "problem" || badge ok "${net_reachable:-0}/${net_targets:-0} reachable")</td></tr>
<tr><td>Clock</td><td>$( [ "${clock_offset_seconds#-}" -gt 120 ] && badge warn "${clock_offset_seconds}s off" || echo "${clock_offset_seconds}s off internet time")</td></tr>
<tr><td>Internet exposure</td><td>$(case $exposure_status in (1) badge bad "reachable from the internet";; (0) badge ok "no sign";; (*) echo "not checked yet";; esac)$( [ "$router_upnp" = 1 ] && echo " $(badge warn "router UPnP on")")</td></tr>
<tr><td>YARA</td><td>$( [ "${yara_rules:-0}" -gt 0 ] && echo "$yara_rules rules, " )$( [ "${yara_hits_30d:-0}" -gt 0 ] && badge warn "$yara_hits_30d matches (30 d)" || badge ok "no matches")$( [ "${yara_last:-0}" -gt 0 ] && echo " <small style='color:var(--mut)'>checked $(ts $yara_last)</small>")</td></tr>
$( [ "${sys_state:-none}" != none ] && echo "<tr><td>System</td><td>$(case $sys_state in (ok) badge ok "ok";; (fan) badge bad "FAN FAILING";; (hot) badge warn "too hot";; (*) badge warn "cannot read";; esac) <small style='color:var(--mut)'>$( [ "${sys_systemp:--1}" -ge 0 ] 2>/dev/null && echo "system ${sys_systemp} C, ")$( [ "${sys_cputemp:--1}" -ge 0 ] 2>/dev/null && echo "CPU ${sys_cputemp} C, ")${sys_fans} fans$( [ "${sys_fan_min_rpm:--1}" -ge 0 ] 2>/dev/null && echo " (slowest ${sys_fan_min_rpm} RPM)")</small></td></tr>")
<tr><td>Disks</td><td>$( if [ "${disks_total:-0}" -eq 0 ]; then echo "not checked yet"; elif [ "$disks_failing" -gt 0 ]; then badge bad "$disks_failing failing"; elif [ "$disks_warning" -gt 0 ]; then badge warn "$disks_warning warning"; else badge ok "$disks_ok healthy"; fi)$( [ "${disks_standby:-0}" -gt 0 ] && echo " <small style='color:var(--mut)'>$disks_standby in standby</small>") <small style='color:var(--mut)'>hottest ${disk_temp_max} C</small></td></tr>
$( [ "${power_state:-none}" != none ] && echo "<tr><td>Power (Pi)</td><td>$(case $power_state in (ok) badge ok "ok$( [ "$power_uv_seen" = 1 ] && echo ", under-voltage since boot")";; (undervoltage) badge bad "UNDER-VOLTAGE";; (thermal) badge warn "too hot";; (*) badge warn "cannot read";; esac)$( [ "${power_temp:--1}" -ge 0 ] 2>/dev/null && echo " <small style='color:var(--mut)'>CPU ${power_temp} C</small>")</td></tr>")
$(backup_row)
<tr><td>UPS</td><td>$(case ${ups_state:-none} in (none) echo "none found";; (ok) badge ok "on mains, ${ups_charge}%";; (battery) badge warn "$( [ "$ups_replace_battery" = 1 ] && echo "replace battery" || echo "battery weak")";; (onbattery) badge bad "ON BATTERY ${ups_charge}%";; (lowbattery) badge bad "BATTERY LOW";; (lost) badge bad "not answering";; esac)$( [ "${ups_runtime:--1}" -ge 0 ] 2>/dev/null && echo " <small style='color:var(--mut)'>about $(( ups_runtime / 60 )) min runtime, load ${ups_load}%</small>")</td></tr>
<tr><td>RAID</td><td>$( if [ "${raid_arrays:-0}" -eq 0 ]; then echo "none found"; elif [ "$raid_degraded" -gt 0 ]; then badge bad "$raid_degraded degraded"; else badge ok "$raid_arrays healthy"; fi)$( [ "${raid_rebuilding:-0}" -gt 0 ] && echo " $(badge warn "$raid_rebuilding rebuilding")")</td></tr>
<tr><td>QTS components</td><td>$( [ "${components_eol:-0}" -gt 0 ] && badge warn "$components_eol end-of-life" || badge ok current)</td></tr>
<tr><td>Advisories</td><td>$( [ "${advisories_exploited:-0}" -gt 0 ] && badge bad "$advisories_exploited exploited" )$( [ "${advisories_critical:-0}" -gt "${advisories_exploited:-0}" ] && badge bad "$(( advisories_critical - advisories_exploited )) critical" )$( [ "${advisories_relevant:-0}" -gt 0 ] && badge warn "$advisories_relevant relevant" || badge ok none) <small style='color:var(--mut)'>last 90 days</small></td></tr>
</table><p>$(btn integrity 'Check system files' '' 'Integrity watchdog: compare system files, crontab, autorun.sh, apps, users and open ports with the baseline (takes a few seconds)') $(btn accept 'Accept changes as normal' '' 'Record the current state as the new baseline, after a firmware or app update or a change you made yourself') $(btn posture 'Check QTS settings' '' 'Security check-up: look for risky QTS settings such as UPnP, SMB 1, Telnet or the default admin account') $(btn yara 'YARA check' '' 'Scan new and changed files and /tmp with the full YARA rule set now') $(btn disks 'Check disks' '' 'Read SMART values of every disk and the RAID state now (disks in standby are not woken)') $(btn disktest 'Disk self-test' '' 'Start a short SMART self-test (about 2 minutes) on every disk') $(btn exposure 'Check internet exposure' '' 'Look for connections from the internet and router UPnP port forwards to the NAS (takes up to 30 seconds)')</p></div>
</div>
H
i=$(ls -1t $QPKG_ROOT/log/integrity-*.log 2>/dev/null | head -1)
if [ -n "$i" ] && [ $(( integrity_changes + integrity_state_changes )) -gt 0 ]; then
    echo "<div class=card style='margin-top:12px'><h2>Integrity changes</h2><pre>$( { sed -n '/== State differences/,/== File changes/p' "$i" | grep -E '^[-+]([^-+]|$)|^[0-9]'; grep -E '^[fdl][^:]*: /' "$i"; } | head -60 | html)</pre></div>"
fi
A=$QPKG_ROOT/run/advisories/relevant
if [ -s "$A" ]; then
    echo "<div class=card style='margin-top:12px'><h2>Security advisories for this NAS</h2><table class=list>"
    # exploited and critical first, then newest
    awk -F'|' '{r=3; if ($4=="EXPLOITED") r=0; else if ($4=="CRITICAL") r=1; else if ($4=="HIGH") r=2; print r "|" $0}' "$A" \
        | sort -t'|' -k1,1n -k2,2r | cut -d'|' -f2- | head -15 | while IFS='|' read -r d src id sev sum; do
        case $id in CVE-*) u="https://nvd.nist.gov/vuln/detail/$id";; VU#*) u="https://kb.cert.org/vuls/id/${id#VU#}/";; QSA-*) u="https://www.qnap.com/en/security-advisory/$id";; *) u="";; esac
        case $sev in EXPLOITED|CRITICAL) b=$(badge bad "$sev");; HIGH) b=$(badge warn "$sev");; MEDIUM|LOW|NOTE) b="<span class='b' style='background:var(--mut)'>$(echo "$sev" | html)</span>";; *) b="";; esac
        [ ${#sum} -ge 195 ] && sum="${sum% *} …"
        echo "<tr><td>$(echo "$d" | html)<br><a href='$(echo "$u" | html)' target=_blank rel=noopener style='color:inherit'>$(echo "$id" | html)</a> $b</td><td><small>$(echo "$sum" | html)</small></td></tr>"
    done
    echo "</table><p><small>Check whether each item applies to your model and version. Sources: CISA KEV, NVD (CVEs published by QNAP, and CVEs matching the exact versions of QTS's PHP, Apache, OpenSSL, Samba and OpenSSH), CERT/CC, QNAP's advisory feed. Full list: export below.</small></p></div>"
fi
if [ "${power_state:-none}" != none ]; then
    echo "<div class=card style='margin-top:12px'><h2>Power (Raspberry Pi)</h2><pre>$($R/power.sh status 2>/dev/null | html)</pre></div>"
fi
if [ "${backup_state:-none}" != none ] && [ "$backup_state" != off ]; then
    echo "<div class=card style='margin-top:12px'><h2>Backups</h2><pre>$($R/backup.sh status 2>/dev/null | html)</pre></div>"
fi
if [ "${ups_state:-none}" != none ]; then
    echo "<div class=card style='margin-top:12px'><h2>UPS</h2><pre>$($R/ups.sh status 2>/dev/null | html)</pre></div>"
fi
if [ "${disks_total:-0}" -gt 0 ]; then
    echo "<div class=card style='margin-top:12px'><h2>Disks</h2><table class=list><tr><th>Disk</th><th>Health</th><th>Temp</th><th>Age</th><th>Realloc / pending / offline / CRC</th><th>Last self-test</th></tr>"
    BAYS=$($R/diskhealth.sh bays 2>/dev/null); SERS=$(cat $QPKG_ROOT/run/disks/current 2>/dev/null)
    $R/diskhealth.sh summary 2>/dev/null | while IFS='|' read -r d mo he te ho re pe of cr tt st; do
        case $st in standby) echo "<tr><td>$(echo "$d" | html)</td><td colspan=5><small>in standby, read later</small></td></tr>"; continue;; nosmart) continue;; esac
        case $st in ok) b=$(badge ok "${he:-ok}");; warning) b=$(badge warn warning);; *) b=$(badge bad failing);; esac
        y=""; case $ho in ''|*[!0-9]*) ;; *) y="$(( ho / 8766 )).$(( (ho % 8766) * 10 / 8766 )) y";; esac
        bb=$(echo "$BAYS" | awk -F'|' -v d="$d" '$1==d{print $2; exit}'); sn=$(echo "$SERS" | awk -F'|' -v d="$d" '$1==d{print $2; exit}')
        echo "<tr><td>$(echo "$d" | html)$( [ -n "$bb" ] && echo " &middot; <b>$(echo "$bb" | html)</b>")<br><small>$(echo "$mo" | html)${sn:+ &middot; S/N $(echo "$sn" | html)}</small></td><td>$b</td><td>$(echo "$te" | html) C</td><td>$y</td><td>$(echo "$re / $pe / $of / $cr" | html)</td><td><small>$(echo "$tt" | html)</small></td></tr>"
    done
    echo "</table><pre>$(awk -F'|' '{printf "%s %s: %s/%s disks active [%s]%s\n", $1, $2, $4, $3, $5, ($6 != "-" ? "  " $6 : "")}' $QPKG_ROOT/run/disks/raid 2>/dev/null | html)</pre>"
    days=$(param days "${QUERY_STRING:-}"); case $days in 1|30|90) ;; *) days=7;; esac
    echo "<p><small>History: $(for x in 1 7 30 90; do [ $x = $days ] && printf '<b>%s d</b> ' $x || printf "<a href='?days=%s#disks'>%s d</a> " $x $x; done)</small></p><div id=disks>"
    $R/diskhealth.sh svg $days temp "Temperature (C), last $days day(s)"
    # counters only when one of them is not zero in the period
    for c in realloc:"Reallocated sectors" pending:"Pending sectors" offline:"Offline uncorrectable" crc:"Interface CRC errors"; do
        col=${c%%:*}; i=$(case $col in (realloc) echo 5;; (pending) echo 6;; (offline) echo 7;; (*) echo 8;; esac)
        awk -F'|' -v i=$i -v f=$(( $(date +%s) - days*86400 )) '$1 >= f && $i+0 > 0 {x=1} END{exit !x}' $QPKG_ROOT/run/disks/history 2>/dev/null \
            && $R/diskhealth.sh svg $days $col "${c#*:}, last $days day(s)"
    done
    echo "</div></div>"
fi
if [ "${sys_state:-none}" != none ] && [ "$sys_state" != unreadable ]; then
    sd=$(param days "${QUERY_STRING:-}"); case $sd in 1|30|90) ;; *) sd=7;; esac
    echo "<div class=card style='margin-top:12px' id=system><h2>System temperature and fans</h2><pre>$($R/sysmon.sh status 2>/dev/null | html)</pre>"
    echo "<p><small>History: $(for x in 1 7 30 90; do [ $x = $sd ] && printf '<b>%s d</b> ' $x || printf "<a href='?days=%s#system'>%s d</a> " $x $x; done)</small></p>"
    $R/sysmon.sh svg $sd temp "Temperature (C), last $sd day(s)"
    $R/sysmon.sh svg $sd fan "Fan speed (RPM), last $sd day(s)"
    echo "</div>"
fi
YH=$QPKG_ROOT/run/yara/hits
if [ -s "$YH" ]; then
    echo "<div class=card style='margin-top:12px'><h2>YARA matches (90 days)</h2><table class=list>"
    sort -r "$YH" | head -15 | while IFS='|' read -r d r p; do echo "<tr><td>$(echo "$d" | html)<br><small>$(echo "$r" | html)</small></td><td><small>$(echo "$p" | html)</small></td></tr>"; done
    echo "</table><p><small>A match means the file looks like something a rule describes; check it before acting. Ignore a rule with YARA_IGNORE_RULES in barnacle.conf.</small></p></div>"
fi
[ "$exposure_status" = 1 ] && echo "<div class=card style='margin-top:12px'><h2>Internet exposure</h2><pre>$(sed 1,2d $QPKG_ROOT/run/exposure/report | html)</pre></div>"
p=$(ls -1t $QPKG_ROOT/log/posture-*.log 2>/dev/null | head -1)
[ -n "$p" ] && [ "$posture_findings" -gt 0 ] && echo "<div class=card style='margin-top:12px'><h2>QTS settings check-up</h2><pre>$(sed 1d "$p" | html)</pre></div>"
if ls -d $QPKG_ROOT/quarantine/.meta/*/ >/dev/null 2>&1; then
    echo "<div class=card style='margin-top:12px'><h2>Quarantine</h2><table class=list>"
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
echo "<p><small>Export: advisories <a href='export.cgi?what=advisories&amp;format=csv'>CSV</a> / <a href='export.cgi?what=advisories&amp;format=txt'>TXT</a> · events (30 days) <a href='export.cgi?what=events&amp;format=csv'>CSV</a> / <a href='export.cgi?what=events&amp;format=txt'>TXT</a> · QTS settings check-up <a href='export.cgi?what=posture&amp;format=csv'>CSV</a> / <a href='export.cgi?what=posture&amp;format=txt'>TXT</a> · YARA matches <a href='export.cgi?what=yara&amp;format=csv'>CSV</a> / <a href='export.cgi?what=yara&amp;format=txt'>TXT</a> · disks <a href='export.cgi?what=disks&amp;format=csv'>CSV</a> / <a href='export.cgi?what=disks&amp;format=txt'>TXT</a> · internet exposure <a href='export.cgi?what=exposure&amp;format=txt'>TXT</a> · QTS components <a href='export.cgi?what=components&amp;format=csv'>CSV</a> / <a href='export.cgi?what=components&amp;format=txt'>TXT</a> · status <a href='export.cgi?what=status&amp;format=csv'>CSV</a> / <a href='export.cgi?what=status&amp;format=txt'>TXT</a></small></p>"
echo "<p>$(btn notifytest 'Send test notification' '' 'Send a test message to every notification channel set up in notify.conf') <a style='color:var(--mut)' href='metrics.cgi'>metrics</a> · <a style='color:var(--mut)' href='status.cgi'>status.json</a></p></div>"
cat <<'JS'
<script>document.addEventListener("submit",function(e){var b=e.target.querySelector("button");setTimeout(function(){document.querySelectorAll("button").forEach(function(x){x.disabled=true});if(b)b.textContent+=" – working…"},0)})</script>
JS
echo "</main></body></html>"
