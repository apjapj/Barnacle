#!/bin/sh
# Health, metrics and update checks. Runs every 15 minutes (HEALTH_SCHEDULE).
#   health.sh run       checks + self-repair + metrics + heartbeats + Home Assistant sensors
#   health.sh summary   short text for the digest
#   health.sh vars      key=value status (used by the status page, metrics and JSON)
R=${BARNACLE_DIR:-/opt/barnacle}   # BARNACLE_DIR is for the tests only
. $R/lib.sh
ST=$QPKG_ROOT/run/health; mkdir -p "$ST"

age_days(){ [ -e "$1" ] && echo $(( ( $(now) - $(stat -c %Y "$1") ) / 86400 )) || echo -1; }
newest(){ ls -1t $1 2>/dev/null | head -1; }

raw_vars(){
    v=$(cat $QPKG_ROOT/VERSION 2>/dev/null)
    echo "version=$v"
    echo "barnacle_version=$(cat $QPKG_ROOT/BARNACLE_VERSION 2>/dev/null)"
    pid_alive $QPKG_ROOT/run/clamd.pid && echo clamd_up=1 || echo clamd_up=0
    pid_alive $QPKG_ROOT/run/freshclam.pid && echo freshclam_up=1 || echo freshclam_up=0
    d=$(ls $QPKG_ROOT/db/daily.c?d 2>/dev/null | head -1)
    echo "db_daily_version=$($R/bin/sigtool --info "$d" 2>/dev/null | awk -F': ' '/^Version/{print $2}')"
    echo "db_age_seconds=$(( $(now) - $(stat -c %Y "$d" 2>/dev/null || echo 0) ))"
    echo "db_signatures=$($R/bin/sigtool --info "$d" 2>/dev/null | awk -F': ' '/^Signatures/{print $2}')"
    y=$QPKG_ROOT/db/yara-forge-core.yar
    echo "extra_sigs_files=$(grep -vcE '^\s*(#|$)' $QPKG_ROOT/etc/extra-sigs.conf 2>/dev/null)"
    echo "extra_sigs_age_seconds=$( [ -f "$y" ] && echo $(( $(now) - $(stat -c %Y "$y") )) || echo -1)"
    for t in weekly monthly manual; do
        f=$(newest "$QPKG_ROOT/log/scan-$t-*.log")
        if [ -n "$f" ]; then
            echo "scan_${t}_last=$(stat -c %Y "$f")"
            echo "scan_${t}_infected=$(grep -c ' FOUND$' "$f")"
            # only exact summary lines; file names in the report can contain anything, even newlines
            echo "scan_${t}_files=$(grep -a -m1 -E '^Scanned files: [0-9]+$' "$f" | grep -oE '[0-9]+$')"
            s=$(grep -a -m1 -E '^Time: [0-9.]+ sec' "$f" | grep -oE '[0-9]+' | head -1); echo "scan_${t}_duration_seconds=${s:-0}"
        else echo "scan_${t}_last=0"; fi
    done
    i=$(newest "$QPKG_ROOT/log/integrity-*.log")
    echo "integrity_last=$( [ -n "$i" ] && stat -c %Y "$i" || echo 0)"
    echo "integrity_baseline=$(stat -c %Y $QPKG_ROOT/integrity/aide.db.gz 2>/dev/null || echo 0)"
    c=0; sc=0
    # a report older than the current baseline (e.g. the check run just before "accept") is outdated
    if [ -n "$i" ] && [ "$(stat -c %Y "$i")" -lt "$(stat -c %Y $QPKG_ROOT/integrity/aide.db.gz 2>/dev/null || echo 0)" ]; then i=""; fi
    if [ -n "$i" ]; then c=$(grep -cE '^[fdl][^:]*: /' "$i"); sc=$(sed -n '/== State differences/,/== File changes/p' "$i" | grep -cE '^[-+]([^-+]|$)'); fi
    echo "integrity_changes=${c:-0}"; echo "integrity_state_changes=${sc:-0}"
    echo "canary_tripped=$( [ -f $QPKG_ROOT/canary/tripped ] && echo 1 || echo 0)"
    echo "canary_files=$(wc -l < $QPKG_ROOT/canary/manifest 2>/dev/null || echo 0)"
    echo "quarantine_files=$(ls -1d $QPKG_ROOT/quarantine/.meta/*/ 2>/dev/null | wc -l)"
    echo "disk_free_bytes=$(df -Pk "$QPKG_ROOT" | awk 'NR==2{print $4*1024}')"
    echo "clamd_rss_bytes=$( pid_alive $QPKG_ROOT/run/clamd.pid && awk '/VmRSS/{print $2*1024}' "/proc/$(cat "$QPKG_ROOT/run/clamd.pid")/status" || echo 0)"
    echo "posture_findings=$(cat $ST/posture.count 2>/dev/null || echo -1)"
    echo "login_failures_24h=$(cat $ST/loginfail.24h 2>/dev/null || echo 0)"
    # stale once the offered version is installed (the daily check clears it later)
    ua=$(cat $ST/update.available 2>/dev/null)
    case "$ua" in "Barnacle $(cat $QPKG_ROOT/BARNACLE_VERSION 2>/dev/null)"|"ClamAV $(cat $QPKG_ROOT/VERSION 2>/dev/null)") ua=""; rm -f $ST/update.available;; esac
    echo "update_available=$ua"
    echo "last_health=$(cat $ST/last 2>/dev/null || echo 0)"
    echo "clock_offset_seconds=$(cat $ST/clock.offset 2>/dev/null || echo 0)"
    echo "engine_latest=$(cat $ST/engine.latest 2>/dev/null)"
    echo "engine_security=$( [ -s $ST/engine.cves ] && echo 1 || echo 0)"
    echo "engine_freshclam_outdated=$(cat $ST/engine.freshclam_outdated 2>/dev/null || echo 0)"
    echo "net_reachable=$(cat $ST/net.ok 2>/dev/null || echo 0)"
    echo "net_targets=$(cat $ST/net.total 2>/dev/null || echo 0)"
    echo "net_failing_runs=$(cat $ST/net.failcount 2>/dev/null || echo 0)"
    echo "advisories_relevant=$(awk -F'|' -v c="$(date -d "@$(( $(now) - 90*86400 ))" '+%F')" '$1 >= c' $QPKG_ROOT/run/advisories/relevant 2>/dev/null | wc -l)"
    X=$QPKG_ROOT/run/exposure
    echo "exposure_status=$( [ -f $X/report ] && { [ -f $X/exposed ] && echo 1 || echo 0; } || echo -1)"
    echo "exposure_findings=$(cat $X/count 2>/dev/null || echo 0)"
    echo "router_upnp=$( [ "$(cat $X/router_upnp 2>/dev/null)" = on ] && echo 1 || echo 0)"
    echo "components_eol=$(awk -F'|' '$4==1' $QPKG_ROOT/run/advisories/components 2>/dev/null | wc -l)"
    DS=$($R/diskhealth.sh summary 2>/dev/null)
    echo "disks_total=$(echo "$DS" | grep -c .)"
    echo "disks_ok=$(echo "$DS" | grep -c '|ok$')"
    echo "disks_standby=$(echo "$DS" | grep -c '|standby$')"
    echo "disks_warning=$(echo "$DS" | grep -c '|warning$')"
    echo "disks_failing=$(echo "$DS" | grep -c '|failing$')"
    echo "disk_temp_max=$(echo "$DS" | awk -F'|' '$4 ~ /^[0-9]+$/ && $4 > m {m=$4} END{print m+0}')"
    echo "raid_arrays=$(grep -c . $QPKG_ROOT/run/disks/raid 2>/dev/null || echo 0)"
    echo "raid_degraded=$(awk -F'|' '$4 < $3' $QPKG_ROOT/run/disks/raid 2>/dev/null | wc -l)"
    echo "raid_rebuilding=$(awk -F'|' '$6 != "-"' $QPKG_ROOT/run/disks/raid 2>/dev/null | wc -l)"
    echo "disks_last=$(cat $QPKG_ROOT/run/disks/last 2>/dev/null || echo 0)"
    $R/ups.sh vars 2>/dev/null
    $R/backup.sh vars 2>/dev/null
    $R/power.sh vars 2>/dev/null
    $R/sysmon.sh vars 2>/dev/null
    echo "yara_rules=$(cat $QPKG_ROOT/run/yara/count 2>/dev/null || echo 0)"
    echo "yara_hits_30d=$(awk -F'|' -v c="$(date -d "@$(( $(now) - 30*86400 ))" '+%F')" 'substr($1,1,10) >= c' $QPKG_ROOT/run/yara/hits 2>/dev/null | wc -l)"
    echo "yara_last=$(cat $QPKG_ROOT/run/yara/last_run 2>/dev/null || echo 0)"
    echo "advisories_critical=$(awk -F'|' -v c="$(date -d "@$(( $(now) - 90*86400 ))" '+%F')" '$1 >= c && ($4=="CRITICAL" || $4=="EXPLOITED")' $QPKG_ROOT/run/advisories/relevant 2>/dev/null | wc -l)"
    echo "advisories_exploited=$(grep -c '|kev|' $QPKG_ROOT/run/advisories/relevant 2>/dev/null || echo 0)"
    echo "events_errors_24h=$(awk -v s="$(date -d "@$(( $(now) - 86400 ))" '+%F %T')" 'substr($0,1,19) > s && /\/(error|critical)\]/' $QPKG_ROOT/log/barnacle.log 2>/dev/null | wc -l)"
}

# vars: raw_vars made safe. Only known-shaped lines pass, first value per key wins, every value
# is numeric except a few version strings limited to [A-Za-z0-9 ._-]. Nothing is ever eval'd.
vars(){ raw_vars | sanitize; }
sanitize(){
    awk '
        !/^[a-z0-9_]+=/ {next}
        { k=$0; sub(/=.*/,"",k); v=substr($0, length(k)+2) }
        (k in seen) {next}
        { seen[k]=1 }
        k=="version" || k=="barnacle_version" || k=="update_available" || k=="engine_latest" || k=="ups_state" || k=="backup_state" || k=="power_state" || k=="sys_state" {
            if (v !~ /^[A-Za-z0-9 ._-]*$/) v=""; print k "=" v; next }
        { if (v !~ /^-?[0-9]+$/) v=0; print k "=" v }'
}
# load_vars: set the variables from vars without eval (export takes the name=value as data)
load_vars(){
    # shellcheck disable=SC2163  # export name=value from data on purpose: never eval
    while IFS= read -r line; do export "$line"; done <<EOF
$(vars)
EOF
}

metrics(){ # Prometheus text format
    load_vars
    h=$(hostname)
    m(){ echo "# HELP barnacle_$1 $3"; echo "# TYPE barnacle_$1 gauge"; echo "barnacle_$1{host=\"$h\"} ${2:-0}"; }
    m up 1 "Exporter ran"
    m clamd_up "$clamd_up" "clamd running"
    m freshclam_up "$freshclam_up" "freshclam daemon running"
    m db_daily_version "$db_daily_version" "daily.cvd version"
    m db_age_seconds "$db_age_seconds" "Age of the daily signature database"
    m db_signatures "$db_signatures" "Signatures in daily database"
    m extra_sigs_age_seconds "$extra_sigs_age_seconds" "Age of the YARA Forge rules (-1 = missing)"
    for t in weekly monthly manual; do
        eval "l=\$scan_${t}_last i=\${scan_${t}_infected:-0} f=\${scan_${t}_files:-0} d=\${scan_${t}_duration_seconds:-0}"
        echo "barnacle_scan_last_timestamp{host=\"$h\",tier=\"$t\"} $l"
        echo "barnacle_scan_infected{host=\"$h\",tier=\"$t\"} $i"
        echo "barnacle_scan_files{host=\"$h\",tier=\"$t\"} $f"
        echo "barnacle_scan_duration_seconds{host=\"$h\",tier=\"$t\"} $d"
    done
    m integrity_last_timestamp "$integrity_last" "Last integrity check"
    m integrity_file_changes "$integrity_changes" "Files changed since baseline"
    m integrity_state_changes "$integrity_state_changes" "State lines changed since baseline"
    m canary_tripped "$canary_tripped" "Ransomware canary tripped (1 = yes)"
    m canary_files "$canary_files" "Canary files armed"
    m quarantine_files "$quarantine_files" "Files in quarantine"
    m disk_free_bytes "$disk_free_bytes" "Free space on the Barnacle volume"
    m clamd_rss_bytes "$clamd_rss_bytes" "clamd resident memory"
    m posture_findings "$posture_findings" "Findings in the last security check-up"
    m login_failures_24h "$login_failures_24h" "Failed logins in the last 24 h"
    m update_available "$( [ -n "$update_available" ] && echo 1 || echo 0)" "Newer release available"
    m errors_24h "$events_errors_24h" "Error/critical events in the last 24 h"
    m last_health_timestamp "$last_health" "Last health run"
    m clock_offset_seconds "$clock_offset_seconds" "NAS clock minus internet time"
    m engine_outdated "$( [ -n "$engine_latest" ] || [ "$engine_freshclam_outdated" = 1 ] && echo 1 || echo 0)" "Bundled ClamAV is older than the newest release"
    m engine_security_update "$engine_security" "The newer ClamAV release contains security fixes"
    m net_reachable "$net_reachable" "Internet services reachable (of net_targets)"
    m net_targets "$net_targets" "Internet services checked"
    m net_failing_runs "$net_failing_runs" "Consecutive health runs with connectivity problems"
    m advisories_relevant "$advisories_relevant" "QNAP advisories in the last 90 days that mention QTS or an installed app"
    m advisories_exploited "$advisories_exploited" "Actively exploited QNAP vulnerabilities seen (CISA KEV)"
    m advisories_critical "$advisories_critical" "Critical or exploited advisories in the last 90 days (all sources)"
    m exposure_status "$exposure_status" "1 = the NAS looks reachable from the internet, 0 = no sign, -1 = not checked"
    m router_upnp "$router_upnp" "1 = the router has UPnP turned on"
    m components_eol "$components_eol" "QTS components whose upstream support has ended"
    m yara_rules "$yara_rules" "YARA rules in use (full set)"
    m yara_hits_30d "$yara_hits_30d" "YARA matches in the last 30 days"
    m disks_total "$disks_total" "Internal disks seen"
    m disks_warning "$disks_warning" "Disks with reallocated sectors, CRC or uncorrectable errors, or too hot"
    m disks_failing "$disks_failing" "Disks failing (SMART health, pending/offline sectors, failed self-test)"
    m raid_degraded "$raid_degraded" "Degraded RAID arrays"
    m raid_rebuilding "$raid_rebuilding" "RAID arrays rebuilding or checking"
    if [ "${sys_state:-none}" != none ] && [ "$sys_state" != unreadable ]; then
        m system_ok "$( [ "$sys_state" = ok ] && echo 1 || echo 0)" "NAS temperatures and fans fine"
        [ "$sys_systemp" != -1 ] && m system_temperature_celsius "$sys_systemp" "NAS system temperature"
        [ "$sys_cputemp" != -1 ] && m cpu_temperature_celsius "$sys_cputemp" "NAS CPU temperature"
        [ "$sys_fan_min_rpm" != -1 ] && m fan_min_rpm "$sys_fan_min_rpm" "Slowest system fan (RPM)"
    fi
    if [ "${power_state:-none}" != none ] && [ "$power_state" != unreadable ]; then
        m power_ok "$( [ "$power_state" = ok ] && echo 1 || echo 0)" "Raspberry Pi power and temperature fine now"
        m power_undervoltage_now "$power_uv_now" "Raspberry Pi under-voltage now"
        m power_undervoltage_since_boot "$power_uv_seen" "Raspberry Pi under-voltage since boot"
        m power_throttled_since_boot "$power_thr_seen" "Raspberry Pi throttled since boot"
        [ "$power_temp" != -1 ] && m power_cpu_temperature_celsius "$power_temp" "Raspberry Pi CPU temperature"
    fi
    if [ "${backup_state:-none}" != none ] && [ "$backup_state" != off ]; then
        m backup_ok "$( [ "$backup_state" = ok ] && echo 1 || echo 0)" "Backup jobs up to date"
        m backup_findings "${backup_findings:-0}" "Backup problems (stopped app, overdue or failed jobs)"
        m backup_oldest_success_timestamp "${backup_oldest_ok:-0}" "Oldest last-successful run among scheduled backup jobs (epoch)"
    fi
    if [ "${ups_state:-none}" != none ]; then
        m ups_ok "$( [ "$ups_state" = ok ] && echo 1 || echo 0)" "UPS fine (on mains, battery good)"
        m ups_on_battery "$ups_on_battery" "NAS running on UPS battery"
        m ups_replace_battery "$ups_replace_battery" "UPS asks for a battery replacement"
        for k in charge runtime load input_voltage; do eval v=\$ups_$k; [ "$v" != -1 ] && m ups_$k "$v" "UPS $k"; done
    fi
    $R/diskhealth.sh summary 2>/dev/null | while IFS='|' read -r d mo he te ho re pe of cr tt st; do
        case $st in standby|nosmart) continue;; esac
        mo=$(echo "$mo" | tr -cd 'A-Za-z0-9._ -')
        for kv in "temperature_celsius:$te" "power_on_hours:$ho" "reallocated_sectors:$re" "pending_sectors:$pe" "offline_uncorrectable:$of" "crc_errors:$cr"; do
            v=${kv#*:}; case $v in ''|*[!0-9]*) continue;; esac
            echo "barnacle_disk_${kv%%:*}{host=\"$h\",disk=\"$d\",model=\"$mo\"} $v"
        done
        echo "barnacle_disk_ok{host=\"$h\",disk=\"$d\",model=\"$mo\"} $( [ "$st" = ok ] && echo 1 || echo 0)"
    done
}

ha_state(){ # sensor.<entity> in Home Assistant via REST (attributes carry the details)
    [ -n "${HA_URL:-}" ] && [ -n "${HA_TOKEN:-}" ] || return 0
    load_vars
    h=$(hostname | tr 'A-Z-' 'a-z_')
    status=ok
    [ "$clamd_up" = 1 ] || status=degraded
    [ "$db_age_seconds" -gt 259200 ] && status=degraded
    [ "$integrity_changes" -gt 0 ] || [ "$integrity_state_changes" -gt 0 ] && status=changed
    [ "$events_errors_24h" -gt 0 ] && status=alert
    { [ "$disks_failing" -gt 0 ] || [ "$raid_degraded" -gt 0 ]; } && status=disk
    [ "$canary_tripped" = 1 ] && status=ransomware
    body="{\"state\":\"$status\",\"attributes\":{\"friendly_name\":\"Barnacle $(hostname)\",\"icon\":\"mdi:shield-bug\",\"clamd_up\":$clamd_up,\"db_daily_version\":\"$db_daily_version\",\"db_age_hours\":$(( db_age_seconds / 3600 )),\"last_weekly_scan\":\"$( [ "${scan_weekly_last:-0}" -gt 0 ] && date -d @$scan_weekly_last '+%FT%T')\",\"weekly_infected\":${scan_weekly_infected:-0},\"integrity_changes\":$integrity_changes,\"canary_tripped\":$canary_tripped,\"posture_findings\":$posture_findings,\"internet_exposed\":$exposure_status,\"yara_hits_30d\":$yara_hits_30d,\"disks_failing\":$disks_failing,\"disks_warning\":$disks_warning,\"raid_degraded\":$raid_degraded,\"disk_temp_max\":$disk_temp_max,\"system_state\":\"${sys_state:-none}\",\"system_temp\":${sys_systemp:--1},\"fan_min_rpm\":${sys_fan_min_rpm:--1},\"power_state\":\"${power_state:-none}\",\"backup_state\":\"${backup_state:-none}\",\"backup_oldest_ok_days\":$( [ "${backup_oldest_ok:-0}" -gt 0 ] && echo $(( ( $(now) - backup_oldest_ok ) / 86400 )) || echo -1),\"ups_state\":\"${ups_state:-none}\",\"ups_charge\":${ups_charge:--1},\"ups_runtime_min\":$(( ${ups_runtime:--60} / 60 )),\"advisories_critical\":$advisories_critical,\"login_failures_24h\":$login_failures_24h,\"errors_24h\":$events_errors_24h,\"update_available\":\"$update_available\"}}"
    curl_cfg url "$HA_URL/api/states/sensor.barnacle_$h" header "Authorization: Bearer $HA_TOKEN" \
        | $R/bin/curl -K - -sS -m 20 -o /dev/null -H 'Content-Type: application/json' --data-raw "$body" 2>>$QPKG_ROOT/log/barnacle.log
}

connectivity_check(){ # can the NAS reach what Barnacle needs? (gateway, DNS, HTTPS)
    [ "${CONNECTIVITY_CHECK:-yes}" = yes ] || return 0
    gw=$(route -n 2>/dev/null | awk '$1=="0.0.0.0" && $4 ~ /G/ {print $2; exit}')
    fail=""
    [ -n "$gw" ] && ! ping -c 2 -W 3 "$gw" >/dev/null 2>&1 && fail="$fail gateway $gw not answering;"
    nslookup "${CONNECTIVITY_DNS_NAME:-database.clamav.net}" >/dev/null 2>&1 || fail="$fail DNS lookup failed;"
    ok=0; n=0
    for u in ${CONNECTIVITY_URLS:-https://database.clamav.net/ https://github.com/ https://www.cisa.gov/}; do
        n=$((n+1))
        c=$($R/bin/curl -sS -o /dev/null -m 15 -w '%{http_code}' --proto =https -I "$u" 2>/dev/null)
        case $c in 2??|3??|403|404|405) ok=$((ok+1));; *) fail="$fail $u unreachable ($c);";; esac
    done
    echo "$ok" > "$ST/net.ok"; echo "$n" > "$ST/net.total"
    # warn only after two failing runs in a row (one blip is normal)
    if [ -n "$fail" ]; then
        c=$(( $(cat "$ST/net.failcount" 2>/dev/null || echo 0) + 1 )); echo $c > "$ST/net.failcount"
        [ $c -ge 2 ] && net_issue="internet connectivity problem:$fail"
    else
        rm -f "$ST/net.failcount"
    fi
    return 0
}

clock_check(){ # compare the clock with the Date header of a well-known HTTPS server (hourly)
    [ "${CLOCK_CHECK:-yes}" = yes ] || return 0
    [ $(( $(now) - $(stat -c %Y "$ST/clock.checked" 2>/dev/null || echo 0) )) -lt 3600 ] && return 0
    touch "$ST/clock.checked"
    d=$($R/bin/curl -sSI -m 20 --proto =https "${CLOCK_CHECK_URL:-https://www.cloudflare.com/}" 2>/dev/null | tr -d '\r' | sed -n 's/^[Dd]ate: //p' | head -1)
    [ -n "$d" ] || return 0
    # "Wed, 03 Dec 2026 16:50:00 GMT" -> epoch (BusyBox date needs a numeric form)
    set -- $d
    case $3 in Jan) mo=01;; Feb) mo=02;; Mar) mo=03;; Apr) mo=04;; May) mo=05;; Jun) mo=06;; Jul) mo=07;;
                Aug) mo=08;; Sep) mo=09;; Oct) mo=10;; Nov) mo=11;; Dec) mo=12;; *) return 0;; esac
    remote=$(TZ=UTC date -d "$4-$mo-$2 $5" +%s 2>/dev/null) || return 0
    off=$(( $(now) - remote )); abs=${off#-}
    echo "$off" > "$ST/clock.offset"
    [ "$abs" -gt "${CLOCK_MAX_OFFSET:-120}" ] && clock_issue="the clock is off by ${off}s (check Control Panel > System > Time, NTP)"
    return 0
}

# vernewer A B: true when version A is higher than B (numeric parts; BusyBox sort has no -V)
vernewer(){
    awk -v a="$1" -v b="$2" 'BEGIN{ n=split(a,x,"."); m=split(b,y,"."); k=(n>m?n:m)
        for (i=1;i<=k;i++) { p=x[i]+0; q=y[i]+0; if (p>q) exit 0; if (p<q) exit 1 } exit 1 }'
}
# highest version in a list (one per line)
vermax(){ v=""; while IFS= read -r x; do [ -z "$v" ] || vernewer "$x" "$v" && v=$x; done; echo "$v"; }

engine_check(){ # once a day: is the bundled ClamAV engine still the newest?
    [ "${ENGINE_CHECK:-yes}" = yes ] || return 0
    [ $(( $(now) - $(stat -c %Y "$ST/engine.checked" 2>/dev/null || echo 0) )) -lt 86400 ] && return 0
    touch "$ST/engine.checked"
    cur=$(cat $QPKG_ROOT/VERSION)
    # the releases page redirects to .../releases/tag/clamav-X.Y.Z (no GitHub API rate limit)
    latest=$($R/bin/curl -sS -o /dev/null -m 30 --proto =https -w '%{redirect_url}' \
             https://github.com/Cisco-Talos/clamav/releases/latest 2>/dev/null | sed -n 's|.*/releases/tag/clamav-\([0-9.]*\)$|\1|p')
    # freshclam also says so when the signatures need a newer engine
    outdated_log=0
    tail -2000 "$QPKG_ROOT/log/freshclam.log" 2>/dev/null | grep -q 'OUTDATED' && outdated_log=1
    if [ -n "$latest" ] && vernewer "$latest" "$cur"; then
        if [ "$(cat "$ST/engine.latest" 2>/dev/null)" != "$latest" ]; then
            echo "$latest" > "$ST/engine.latest"; now > "$ST/engine.first_seen"; rm -f "$ST/engine.warned"
            cves=$($R/bin/curl -sSL -m 30 --proto =https --max-filesize 5000000 \
                   "https://github.com/Cisco-Talos/clamav/releases/tag/clamav-$latest" 2>/dev/null \
                   | grep -oE 'CVE-[0-9]{4}-[0-9]+' | sort -u | head -8 | tr '\n' ' ')
            echo "$cves" > "$ST/engine.cves"
            alert engine-update "ClamAV $latest is released (installed: $cur)${cves:+, with security fixes: $cves}. A Barnacle release with the new engine is pending; App Center will offer it."
        fi
        # a security release that Barnacle has not shipped after 14 days gets a warning (once)
        if [ -s "$ST/engine.cves" ] && [ ! -f "$ST/engine.warned" ] && \
           [ $(( $(now) - $(cat "$ST/engine.first_seen" 2>/dev/null || now) )) -gt 1209600 ]; then
            touch "$ST/engine.warned"
            alert engine-outdated "ClamAV $cur is older than $latest, which fixes security problems ($(cat "$ST/engine.cves")), and no Barnacle update has shipped it for 14 days. Check https://github.com/apjapj/Barnacle/releases"
        fi
    elif [ -n "$latest" ]; then
        rm -f "$ST/engine.latest" "$ST/engine.cves" "$ST/engine.first_seen" "$ST/engine.warned"
    fi
    echo "$outdated_log" > "$ST/engine.freshclam_outdated"
    return 0
}

update_check(){ # once a day
    [ "${UPDATE_CHECK:-yes}" = yes ] || return 0
    [ $(( $(now) - $(stat -c %Y "$ST/update.checked" 2>/dev/null || echo 0) )) -lt 86400 ] && return 0
    touch "$ST/update.checked"
    if [ -n "${UPDATE_CHECK_URL:-}" ]; then   # Barnacle's GitHub "releases/latest" page
        what=Barnacle; cur=$(cat $QPKG_ROOT/BARNACLE_VERSION)
        # The page redirects to .../releases/tag/vX.Y.Z. This avoids GitHub's API, which allows only
        # 60 anonymous requests per hour per public IP (shared by every device behind the router).
        u=$UPDATE_CHECK_URL
        case $u in https://api.github.com/repos/*/releases/latest) u=https://github.com/${u#https://api.github.com/repos/};; esac
        latest=$($R/bin/curl -sS -o /dev/null -m 30 --proto =https -w '%{redirect_url}' "$u" 2>/dev/null | sed -n 's|.*/releases/tag/v\{0,1\}\([0-9.]*\)$|\1|p')
    else
        what=ClamAV; cur=$(cat $QPKG_ROOT/VERSION)
        latest=$($R/bin/curl -fsSL -m 30 --proto =https --proto-redir =https -A Mozilla/5.0 https://www.clamav.net/downloads 2>/dev/null | grep -oE 'clamav-[0-9]+\.[0-9]+\.[0-9]+\.tar\.gz' | sed 's/clamav-//;s/\.tar\.gz//' | vermax)
    fi
    # a version number only: the value ends up in HTML, JSON and alerts
    case $latest in ''|*[!0-9.]*) return 0;; esac
    if vernewer "$latest" "$cur"; then
        if [ "$(cat $ST/update.available 2>/dev/null)" != "$what $latest" ]; then
            echo "$what $latest" > "$ST/update.available"
            alert update-available "$what $latest is available (installed: $cur). Install the new package from the releases page, or rebuild with make-qpkg.sh."
        fi
    else rm -f "$ST/update.available"; fi
}

login_failures(){ # QTS connection log: action 9 = login failed
    cut24=$(date -d "@$(( $(now) - 86400 ))" '+%F,%T'); cut15=$(date -d "@$(( $(now) - 900 ))" '+%F,%T')
    conn_log_tool -q -v -s 1 -l 0 -o 20000 2>/dev/null | awk -F, -v a="$cut24" -v b="$cut15" '
        NR>2 && $10==9 && ($3 "," $4) >= a {d++; if (($3 "," $4) >= b) {r++; ip[$6]++}}
        END{print d+0 > "/dev/stderr"; for (k in ip) printf "%s x%d ", k, ip[k]; }' 2>"$ST/loginfail.24h" > "$ST/loginfail.recent"
    recent=$(cat "$ST/loginfail.recent")
    n=$(echo "$recent" | grep -oE 'x[0-9]+' | tr -d x | awk '{s+=$1} END{print s+0}')
    [ "$n" -ge "${LOGIN_FAIL_THRESHOLD:-10}" ] && alert login-failures "$n failed logins in the last 15 minutes: $recent"
}

rotate_logs(){ # keep barnacle.log under ~5 MB, 3 old copies
    for f in $QPKG_ROOT/log/barnacle.log; do
        [ -f "$f" ] && [ "$(wc -c < "$f")" -gt 5000000 ] || continue
        rm -f "$f.3"; [ -f "$f.2" ] && mv "$f.2" "$f.3"; [ -f "$f.1" ] && mv "$f.1" "$f.2"; mv "$f" "$f.1"; : > "$f"
    done
}

run(){
    rotate_logs
    heartbeat health start
    issues=""
    if [ "${CLAMD_ENABLE:-yes}" = yes ] && ! pid_alive $QPKG_ROOT/run/clamd.pid; then
        $R/bin/clamd >/dev/null 2>&1 && issues="$issues clamd was down and has been restarted;" || issues="$issues clamd is down and failed to restart;"
    fi
    if ! pid_alive $QPKG_ROOT/run/freshclam.pid; then
        $R/bin/freshclam -d >/dev/null 2>&1; issues="$issues freshclam daemon was down and has been restarted;"
    fi
    d=$(ls $QPKG_ROOT/db/daily.c?d 2>/dev/null | head -1)
    a=$(age_days "$d"); [ "$a" -ge "${SIG_MAX_AGE_DAYS:-3}" ] && issues="$issues signatures are $a days old;"
    y=$QPKG_ROOT/db/yara-forge-core.yar
    [ -f "$y" ] && [ "$(age_days "$y")" -ge 21 ] && issues="$issues YARA Forge rules are $(age_days "$y") days old;"
    free=$(df -Pk "$QPKG_ROOT" | awk 'NR==2{print int($4/1048576)}')
    [ "$free" -lt "${DISK_MIN_FREE_GB:-5}" ] && issues="$issues only ${free} GB free on the Barnacle volume;"
    tmpuse=$(df -P /tmp | awk 'NR==2{print int($5)}'); [ "$tmpuse" -ge 90 ] && issues="$issues /tmp is ${tmpuse}% full;"
    if [ -n "${SCAN_PATHS:-}" ] && [ -n "${SCAN_SCHEDULE:-}" ]; then
        l=$(newest "$QPKG_ROOT/log/scan-weekly-*.log")
        inst=$(stat -c %Y $QPKG_ROOT/VERSION)
        [ $(( $(now) - inst )) -gt 777600 ] && { [ -z "$l" ] || [ "$(age_days "$l")" -gt 8 ]; } && issues="$issues the weekly scan has not run for more than 8 days;"
    fi
    if [ -n "${INTEGRITY_SCHEDULE:-}" ]; then
        i=$(newest "$QPKG_ROOT/log/integrity-*.log"); [ -n "$i" ] && [ "$(age_days "$i")" -gt 2 ] && issues="$issues the integrity check has not run for 2 days;"
    fi
    pid_alive $QPKG_ROOT/run/scan.lock/pid || rm -rf $QPKG_ROOT/run/scan.lock 2>/dev/null
    clock_issue=""; net_issue=""
    login_failures
    connectivity_check
    clock_check
    update_check
    engine_check
    $R/guard.sh self-check >/dev/null 2>&1   # Barnacle's own files, every 15 minutes
    [ -n "${EXPOSURE_SCHEDULE-on}" ] && $R/exposure.sh sample >/dev/null 2>&1   # inbound connections from the internet
    metrics > "$QPKG_ROOT/run/metrics.prom.tmp" && mv "$QPKG_ROOT/run/metrics.prom.tmp" "$QPKG_ROOT/run/metrics.prom"
    [ -n "${PUSHGATEWAY_URL:-}" ] && curl_cfg url "$PUSHGATEWAY_URL/metrics/job/barnacle/instance/$(hostname)" \
        | $R/bin/curl -K - -sS -m 20 --data-binary @"$QPKG_ROOT/run/metrics.prom" >/dev/null 2>&1
    ha_state
    now > "$ST/last"
    [ -n "$clock_issue" ] && issues="$issues $clock_issue;"
    [ -n "$net_issue" ] && issues="$issues $net_issue"
    if [ -n "$issues" ]; then
        alert health "${issues% ;}"; heartbeat health fail "$issues"
    else
        heartbeat health ok
    fi
}

summary(){
    load_vars
    echo "Status: clamd $( [ "$clamd_up" = 1 ] && echo running || echo DOWN), signatures $db_daily_version ($(( db_age_seconds / 3600 )) h old)"
    [ "${scan_weekly_last:-0}" -gt 0 ] && echo "Last weekly scan: $(date -d @$scan_weekly_last '+%F %T') (${scan_weekly_infected:-0} infected)" || echo "Last weekly scan: not run yet"
    echo "Integrity: $integrity_changes file / $integrity_state_changes state changes. Canaries: $canary_files files, tripped=$canary_tripped"
    echo "Disks: $disks_total, $disks_failing failing, $disks_warning warning, hottest ${disk_temp_max} C. RAID: $raid_arrays arrays, $raid_degraded degraded, $raid_rebuilding rebuilding"
    echo "Internet exposure: $(case $exposure_status in (1) echo EXPOSED;; (0) echo "no sign";; (*) echo "not checked yet";; esac). Critical advisories (90 days): $advisories_critical"
    echo "Security check-up findings: $( [ "$posture_findings" -ge 0 ] && echo $posture_findings || echo 'not run yet'). Failed logins (24 h): $login_failures_24h"
    [ -n "$update_available" ] && echo "Update available: $update_available"
    return 0
}

case "$1" in
    run) run;;
    vars) vars;;
    sanitize) sanitize;;   # stdin -> safe key=value lines (used by the tests)
    metrics) metrics;;
    summary) summary;;
    *) echo "Usage: $0 {run|vars|metrics|summary}"; exit 1;;
esac
