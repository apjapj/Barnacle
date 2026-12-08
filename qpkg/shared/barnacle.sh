#!/bin/sh
# Barnacle QPKG service script.
#   start|stop|restart|status   service control (QTS App Center calls start/stop)
#   update                      run freshclam and the extra-signature fetch once now
#   sigs                        fetch extra (YARA Forge, SaneSecurity) signatures now
#   integrity [check|accept]    QNAP integrity watchdog (see guard.sh)
#   scan [paths...]             run a scan now (defaults to SCAN_PATHS, the weekly tier)
#   scan --monthly              run the monthly tier (SCAN_MONTHLY_PATHS)
#   event <category> msg        raise an alert (QTS event log, notifications; level from ALERT_<CATEGORY>)
#   notify test|digest          notification channels (notify.sh, etc/notify.conf)
#   canary deploy|check|status|rearm|resume|remove   ransomware canaries (canary.sh)
#   health                      run health checks, metrics, Home Assistant sensors now (health.sh)
#   posture                     run the security check-up now (posture.sh)
#   quarantine list|release <id>|delete <id>
#   advisories [check|list|components]  security advisories (CISA KEV, NVD, CERT/CC, QNAP) and QTS's components
#   yara [check|full [paths]|hits|compile]   YARA scan with the full rule set
#   disks [status|check|test short|test long]  disk health (SMART, self-tests, RAID)
#   ups [status|check]                         UPS battery, runtime, load and power cuts
#   backup [status|check]                      backup jobs (Hybrid Backup Sync): still running?
#   power [status|check]                       Raspberry Pi under-voltage, throttling, temperature
#   system [status|check]                      NAS system and CPU temperature, fans
#   exposure [check|report]     is the NAS reachable from the internet? (connections, router UPnP, lookup)
CONF=/etc/config/qpkg.conf
QPKG_NAME=Barnacle
QPKG_ROOT=$(/sbin/getcfg $QPKG_NAME Install_Path -f $CONF)
[ -n "$QPKG_ROOT" ] || QPKG_ROOT=$(cd "$(dirname "$0")" && pwd)
. "$QPKG_ROOT/lib.sh"
R=${BARNACLE_DIR:-/opt/barnacle}   # BARNACLE_DIR is for the tests only
CRON=/etc/config/crontab
TAG="#_Barnacle_QPKG_"
TOOLS="clamscan clamdscan freshclam clamd clamconf clamdtop sigtool clambc clamsubmit smartctl yara"
PRIVATE_TOOLS="curl aide yarac"

load_settings(){
    [ -f "$QPKG_ROOT/etc/barnacle.conf" ] || cp "$QPKG_ROOT/defaults/barnacle.conf" "$QPKG_ROOT/etc/"
    . "$QPKG_ROOT/etc/barnacle.conf"
    : "${FRESHCLAM_CHECKS:=12}" "${CLAMD_ENABLE:=yes}" "${SCAN_ACTION:=report}"
    : "${EXTRA_SIGS_SCHEDULE=45 */6 * * *}" "${INTEGRITY_SCHEDULE=15 4 * * *}"
    : "${RANSOM_SCHEDULE=*/2 * * * *}" "${HEALTH_SCHEDULE=*/15 * * * *}"
    : "${POSTURE_SCHEDULE=0 7 * * 1}" "${DIGEST_SCHEDULE=30 7 * * *}" "${DIGEST=daily}"
    : "${ADVISORY_SCHEDULE=20 6 * * *}" "${EXPOSURE_SCHEDULE=40 6 * * *}"
    : "${YARA_SCHEDULE=20 */6 * * *}" "${YARA_WITH_SCAN=yes}"
    : "${UPS_SCHEDULE=* * * * *}" "${BACKUP_SCHEDULE=10 8 * * *}" "${POWER_SCHEDULE=*/5 * * * *}" "${SYSMON_SCHEDULE=*/5 * * * *}"
    : "${DISK_SCHEDULE=7 * * * *}" "${DISK_SHORT_TEST=0 3 * * 6}" "${DISK_LONG_TEST=30 1 * * *}"
}

render(){ # template -> etc/ (only if the user has no copy yet)
    [ -f "$QPKG_ROOT/etc/$1" ] && return
    sed -e "s|@R@|$R|g" -e "s|@CHECKS@|$FRESHCLAM_CHECKS|g" "$QPKG_ROOT/defaults/$1" > "$QPKG_ROOT/etc/$1"
}

setup(){
    mkdir -p "$QPKG_ROOT/etc" "$QPKG_ROOT/db" "$QPKG_ROOT/log" "$QPKG_ROOT/run" "$QPKG_ROOT/tmp" "$QPKG_ROOT/quarantine"
    chmod 700 "$QPKG_ROOT/tmp" "$QPKG_ROOT/run" "$QPKG_ROOT/quarantine" "$QPKG_ROOT/log"
    load_settings
    [ -L $R ] || [ ! -e $R ] || { echo "/opt/barnacle exists and is not a symlink"; exit 1; }
    ln -sfn "$QPKG_ROOT" $R
    render freshclam.conf; render clamd.conf
    if grep -q '^ExcludePath /@Recycle/$' "$QPKG_ROOT/etc/clamd.conf"; then   # pre-0.1.3 patterns
        sed -i -e '/^ExcludePath \/@Recycle\/$/d' -e '/^ExcludePath \/\\.@__thumb\/$/d' -e '/^ExcludePath \/@Recently-Snapshot\/$/d' \
               -e '/^ExcludePath \/\\.@__qini$/d' -e '/^ExcludePath \/\\.streams\/$/d' -e '/^ExcludePath \^\/share\/CACHEDEV\[0-9\]+_DATA\/\\.qpkg\/$/d' "$QPKG_ROOT/etc/clamd.conf"
        sed -n '/^ExcludePath/p' "$QPKG_ROOT/defaults/clamd.conf" >> "$QPKG_ROOT/etc/clamd.conf"
    fi
    [ -f "$QPKG_ROOT/etc/extra-sigs.conf" ] || cp "$QPKG_ROOT/defaults/extra-sigs.conf" "$QPKG_ROOT/etc/"
    # freshclam Checks follows barnacle.conf
    sed -i "s|^Checks .*|Checks $FRESHCLAM_CHECKS|" "$QPKG_ROOT/etc/freshclam.conf"
    for t in $TOOLS; do
        ln -sf _wrapper "$QPKG_ROOT/bin/$t"
        [ -e /usr/bin/$t ] && [ ! -L /usr/bin/$t ] || ln -sf "$R/bin/$t" /usr/bin/$t
    done
    for t in $PRIVATE_TOOLS; do ln -sf _wrapper "$QPKG_ROOT/bin/$t"; done
    if [ ! -f "$QPKG_ROOT/etc/notify.conf" ]; then cp "$QPKG_ROOT/defaults/notify.conf" "$QPKG_ROOT/etc/"; fi
    chmod 600 "$QPKG_ROOT/etc/notify.conf"
    # metrics/status JSON need a token: generate one if none is set ("open" keeps them public)
    if grep -q '^METRICS_TOKEN=""' "$QPKG_ROOT/etc/notify.conf"; then
        tok=$(head -c 64 /dev/urandom | sha256sum | cut -c1-40)
        sed -i "s|^METRICS_TOKEN=\"\"|METRICS_TOKEN=\"$tok\"|" "$QPKG_ROOT/etc/notify.conf"
    fi
    # App Center: if Barnacle's repository is registered (App Center > Settings > App Repository),
    # mark this installation as coming from it, so App Center offers updates from that store
    # (a manually installed package otherwise counts as QNAP's and its updates fail)
    if [ -f /etc/config/3rd_pkg_v2.conf ] && [ -z "$(/sbin/getcfg $QPKG_NAME store -f $CONF)" ]; then
        sid=$(awk -F' = ' '/^\[/{sec=substr($0,2,length($0)-2)} /^u = .*(Barnacle\/repo\.cgi|apjapj\/Barnacle)/{print sec; exit}' /etc/config/3rd_pkg_v2.conf)
        case $sid in ''|*[!0-9a-f]*) ;; *) /sbin/setcfg $QPKG_NAME store "$sid" -f $CONF;; esac
    fi
    # status page, metrics and JSON under the QTS web server: /cgi-bin/qpkg/Barnacle/
    [ -d /home/httpd/cgi-bin/qpkg ] && ln -sfn "$QPKG_ROOT/web" /home/httpd/cgi-bin/qpkg/$QPKG_NAME
}


# The crontab is rewritten through a private temp file (not /tmp, which other users can write),
# under a lock, and never replaced by an empty or much shorter file.
CT=$QPKG_ROOT/tmp/cron.$$
cron_set(){
    mkdir -p "$QPKG_ROOT/tmp"; grep -v "$TAG" $CRON > $CT; [ $? -le 1 ] || { rm -f $CT; return 1; }
    [ -n "$SCAN_PATHS" ] && [ -n "$SCAN_SCHEDULE" ] && \
        echo "$SCAN_SCHEDULE $R/barnacle.sh scan >/dev/null 2>&1 $TAG" >> $CT
    [ -n "$SCAN_MONTHLY_PATHS" ] && [ -n "$SCAN_MONTHLY_SCHEDULE" ] && \
        echo "$SCAN_MONTHLY_SCHEDULE $R/barnacle.sh scan --monthly >/dev/null 2>&1 $TAG" >> $CT
    [ -n "$EXTRA_SIGS_SCHEDULE" ] && \
        echo "$EXTRA_SIGS_SCHEDULE $R/sigs.sh >/dev/null 2>&1 $TAG" >> $CT
    [ -n "$INTEGRITY_SCHEDULE" ] && \
        echo "$INTEGRITY_SCHEDULE $R/guard.sh check >/dev/null 2>&1 $TAG" >> $CT
    [ -n "$RANSOM_SCHEDULE" ] && \
        echo "$RANSOM_SCHEDULE $R/canary.sh check >/dev/null 2>&1 $TAG" >> $CT
    [ -n "$HEALTH_SCHEDULE" ] && \
        echo "$HEALTH_SCHEDULE $R/health.sh run >/dev/null 2>&1 $TAG" >> $CT
    [ -n "$ADVISORY_SCHEDULE" ] && \
        echo "$ADVISORY_SCHEDULE $R/advisories.sh check >/dev/null 2>&1 $TAG" >> $CT
    [ -n "$YARA_SCHEDULE" ] && \
        echo "$YARA_SCHEDULE $R/yarascan.sh check >/dev/null 2>&1 $TAG" >> $CT
    [ -n "$DISK_SCHEDULE" ] && \
        echo "$DISK_SCHEDULE $R/diskhealth.sh check >/dev/null 2>&1 $TAG" >> $CT
    [ -n "$DISK_SCHEDULE" ] && [ -n "$DISK_SHORT_TEST" ] && \
        echo "$DISK_SHORT_TEST $R/diskhealth.sh test short >/dev/null 2>&1 $TAG" >> $CT
    [ -n "$DISK_SCHEDULE" ] && [ -n "$DISK_LONG_TEST" ] && \
        echo "$DISK_LONG_TEST $R/diskhealth.sh test long >/dev/null 2>&1 $TAG" >> $CT
    # QTS temperatures and fans: only where QTS's getsysinfo exists
    [ -n "$SYSMON_SCHEDULE" ] && command -v getsysinfo >/dev/null 2>&1 && \
        echo "$SYSMON_SCHEDULE $R/sysmon.sh check >/dev/null 2>&1 $TAG" >> $CT
    # Raspberry Pi power check: only where the Pi firmware tool exists
    [ -n "$POWER_SCHEDULE" ] && { command -v vcgencmd >/dev/null 2>&1 || [ -x /usr/bin/vcgencmd ]; } && \
        echo "$POWER_SCHEDULE $R/power.sh check >/dev/null 2>&1 $TAG" >> $CT
    [ -n "$BACKUP_SCHEDULE" ] && \
        echo "$BACKUP_SCHEDULE $R/backup.sh check >/dev/null 2>&1 $TAG" >> $CT
    [ -n "$UPS_SCHEDULE" ] && \
        echo "$UPS_SCHEDULE $R/ups.sh check >/dev/null 2>&1 $TAG" >> $CT
    [ -n "$EXPOSURE_SCHEDULE" ] && \
        echo "$EXPOSURE_SCHEDULE $R/exposure.sh check >/dev/null 2>&1 $TAG" >> $CT
    [ -n "$POSTURE_SCHEDULE" ] && \
        echo "$POSTURE_SCHEDULE $R/posture.sh >/dev/null 2>&1 $TAG" >> $CT
    if [ -n "$DIGEST_SCHEDULE" ] && [ "$DIGEST" != off ]; then
        ds=$DIGEST_SCHEDULE; [ "$DIGEST" = weekly ] && ds="$(echo "$ds" | awk '{print $1, $2, "*", "*", "1"}')"
        echo "$ds $R/notify.sh digest $DIGEST >/dev/null 2>&1 $TAG" >> $CT
    fi
    cron_apply
}
cron_clear(){ mkdir -p "$QPKG_ROOT/tmp"; grep -v "$TAG" $CRON > $CT; [ $? -le 1 ] || { rm -f $CT; return 1; }; cron_apply; }
cron_apply(){
    mkdir -p "$QPKG_ROOT/tmp"; chmod 700 "$QPKG_ROOT/tmp"
    old=$(grep -vc "$TAG" $CRON 2>/dev/null); new=$(grep -vc "$TAG" "$CT" 2>/dev/null)
    if [ "${new:-0}" -lt "${old:-0}" ] || { [ ! -s "$CT" ] && [ "${old:-0}" -gt 0 ]; }; then
        alert service-error "crontab not updated: the new version would lose system entries ($new < $old lines)"
        rm -f "$CT"; return 1
    fi
    if ! cmp -s "$CT" $CRON; then
        lock=$QPKG_ROOT/run/cron.lock; i=0
        # a lock left by a killed process is cleared after 5 minutes
        [ -d "$lock" ] && [ $(( $(date +%s) - $(stat -c %Y "$lock") )) -gt 300 ] && rmdir "$lock" 2>/dev/null
        while ! mkdir "$lock" 2>/dev/null; do
            i=$((i+1)); [ $i -gt 30 ] && { alert service-error "crontab busy, not updated"; rm -f "$CT"; return 1; }; sleep 1
        done
        cp "$CT" "$CRON.barnacle-new" && mv "$CRON.barnacle-new" $CRON && crontab $CRON && /etc/init.d/crond.sh restart >/dev/null 2>&1
        rmdir "$lock" 2>/dev/null
    fi
    rm -f "$CT"
}

have_db(){ ls "$QPKG_ROOT"/db/main.c?d "$QPKG_ROOT"/db/daily.c?d >/dev/null 2>&1; }

start(){
    ENABLED=$(/sbin/getcfg $QPKG_NAME Enable -u -d FALSE -f $CONF)
    [ "$ENABLED" = TRUE ] || { echo "$QPKG_NAME is disabled."; exit 1; }
    setup
    if ! have_db; then
        echo "Downloading signature database (first start)..."
        $R/bin/freshclam --stdout || { alert update-failed "initial signature download failed"; }
    fi
    ls "$QPKG_ROOT"/db/yara-forge-core.yar >/dev/null 2>&1 || [ -z "$EXTRA_SIGS_SCHEDULE" ] || $R/sigs.sh
    pid_alive $QPKG_ROOT/run/freshclam.pid || $R/bin/freshclam -d
    if [ "$CLAMD_ENABLE" = yes ] && have_db && ! pid_alive $QPKG_ROOT/run/clamd.pid; then
        $R/bin/clamd || alert service-error "clamd failed to start, see $R/log/clamd.log"
    fi
    [ -n "$DISK_SCHEDULE" ] && ( $R/diskhealth.sh check >/dev/null 2>&1 & )
    [ -n "$UPS_SCHEDULE" ] && ( $R/ups.sh check >/dev/null 2>&1 & )
    [ -n "$BACKUP_SCHEDULE" ] && ( $R/backup.sh check >/dev/null 2>&1 & )
    [ -n "$POWER_SCHEDULE" ] && ( $R/power.sh check >/dev/null 2>&1 & )
    [ -n "$SYSMON_SCHEDULE" ] && ( $R/sysmon.sh check >/dev/null 2>&1 & )
    ( $R/yarascan.sh compile >/dev/null 2>&1 & )
    cron_set
    [ -f "$QPKG_ROOT/integrity/aide.db.gz" ] || [ -z "$INTEGRITY_SCHEDULE" ] || $R/guard.sh accept >/dev/null
    [ -s "$QPKG_ROOT/canary/manifest" ] || [ -z "$RANSOM_SCHEDULE" ] || $R/canary.sh deploy >/dev/null
    ( $R/health.sh run >/dev/null 2>&1 & )
    alert service "service started ($(cat $QPKG_ROOT/VERSION))"
}

stop(){
    load_settings 2>/dev/null
    cron_clear
    for p in clamd freshclam; do
        f=$QPKG_ROOT/run/$p.pid
        if pid_alive $f; then
            kill "$(cat $f)"; i=0
            while pid_alive $f && [ $i -lt 30 ]; do sleep 1; i=$((i+1)); done
            pid_alive $f && kill -9 "$(cat $f)"
        fi
        rm -f $f
    done
    for t in $TOOLS; do [ "$(readlink /usr/bin/$t)" = "$R/bin/$t" ] && rm -f /usr/bin/$t; done
    [ -L /home/httpd/cgi-bin/qpkg/$QPKG_NAME ] && rm -f /home/httpd/cgi-bin/qpkg/$QPKG_NAME
    alert service "service stopped"
}

status(){
    for p in clamd freshclam; do
        pid_alive $QPKG_ROOT/run/$p.pid && echo "$p: running (pid $(cat $QPKG_ROOT/run/$p.pid))" || echo "$p: stopped"
    done
    $R/bin/clamscan --version 2>/dev/null
    echo "canaries: $($R/canary.sh status | tr '\n' ' ')"
    echo "status page: http(s)://$(hostname):$(/sbin/getcfg System 'Web Access Port' -d 8080)/cgi-bin/qpkg/$QPKG_NAME/index.cgi"
    grep "$TAG" $CRON | sed "s| $TAG||;s|^|scheduled: |"
}

scan(){
    setup >/dev/null
    tier=weekly
    if [ "$1" = --monthly ]; then tier=monthly; shift; paths=$SCAN_MONTHLY_PATHS
    elif [ $# -gt 0 ]; then tier=manual; paths=$*
    else paths=$SCAN_PATHS; fi
    [ -n "$paths" ] || { echo "no paths to scan"; exit 1; }
    # /share/<name> are symlinks to the volume; clamd does not follow a symlinked start folder
    # (it scanned nothing), so pass the real paths
    real=""; for p in $paths; do r=$(readlink -f -- "$p" 2>/dev/null) && [ -e "$r" ] && real="$real $r"; done
    paths=${real# }
    [ -n "$paths" ] || { echo "none of the scan paths exist"; alert scan-error "$tier scan: none of the paths exist"; exit 1; }
    lock=$QPKG_ROOT/run/scan.lock
    # one scan at a time; a scheduled scan waits (up to 24 h) for a running one to finish
    waited=0
    while ! mkdir $lock 2>/dev/null; do
        if ! pid_alive $lock/pid; then rm -rf $lock; continue; fi
        [ $tier = manual ] && { echo "a scan is already running"; exit 1; }
        [ $waited -ge 86400 ] && { alert scan-error "$tier scan skipped, previous scan still running"; exit 1; }
        sleep 60; waited=$((waited+60))
    done
    echo $$ > $lock/pid; trap 'rm -rf $lock' EXIT
    out=$QPKG_ROOT/log/scan-$tier-$(date +%Y%m%d-%H%M%S).log
    act=""; [ "$SCAN_ACTION" = move ] && act="--move=$R/quarantine"
    mkdir -p "$QPKG_ROOT/quarantine"
    # shellcheck disable=SC2010  # quarantine names are made by clamd/barnacle, one per line
    ls -1A "$QPKG_ROOT/quarantine" | grep -v '^\.meta$' > "$QPKG_ROOT/tmp/qbefore.$$"
    alert scan "$tier scan started: $paths"
    [ $tier = manual ] || heartbeat scan start
    if [ "$CLAMD_ENABLE" = yes ] && pid_alive $QPKG_ROOT/run/clamd.pid; then
        # shellcheck disable=SC2086
        $R/bin/clamdscan --multiscan --fdpass --infected $act $SCAN_OPTS $paths > "$out" 2>&1
    else
        # shellcheck disable=SC2086
        $R/bin/clamscan -r --infected --cross-fs=no $act $SCAN_OPTS \
            --exclude-dir='^/share/(CACHEDEV[0-9]+_DATA/)?[^/]+/(@Recycle|@Recently-Snapshot|\.@__thumb)$' \
            $paths > "$out" 2>&1
    fi
    rc=$?
    n=$(grep -c ' FOUND$' "$out")
    quarantine_record "$out" "$QPKG_ROOT/tmp/qbefore.$$"; rm -f "$QPKG_ROOT/tmp/qbefore.$$"
    vt=""
    if [ $rc = 1 ] && [ -n "${VT_API_KEY:-}" ]; then   # free API: 4 lookups/min
        k=0
        grep ' FOUND$' "$out" | sed 's/: [^:]* FOUND$//' | head -4 > $QPKG_ROOT/tmp/vt.$$
        while IFS= read -r f; do
            # only files inside the scanned shares (report lines can be forged by file names)
            if [ -f "$f" ]; then root_of "$(dirname -- "$f")" >/dev/null || continue
            else  # moved to quarantine: find it through the entries recorded above
                qm=$(grep -lxF -- "$f" $QPKG_ROOT/quarantine/.meta/*/orig 2>/dev/null | head -1)
                [ -n "$qm" ] || continue; f=$QPKG_ROOT/quarantine/$(cat "${qm%/orig}/qname")
            fi
            [ $k -gt 0 ] && sleep 16; k=$((k+1)); vt="$vt $(basename "$f"): $(vt_lookup "$f");"
        done < $QPKG_ROOT/tmp/vt.$$
        rm -f $QPKG_ROOT/tmp/vt.$$
    fi
    case $rc in
        0) alert scan "$tier scan finished, no threats found"; [ $tier = manual ] || heartbeat scan ok;;
        1) alert virus "$tier scan found $n infected file(s): $(grep ' FOUND$' "$out" | head -5 | tr '\n' ' ')${vt:+ $vt} report: $out"
           [ $tier = manual ] || heartbeat scan fail "$n infected";;
        *) alert scan-error "$tier scan finished with errors (code $rc), report: $out"; [ $tier = manual ] || heartbeat scan fail "error $rc";;
    esac
    ls -1t $QPKG_ROOT/log/scan-*.log 2>/dev/null | tail -n +31 | xargs rm -f
    # the full YARA rule set over the same paths (rules ClamAV cannot load)
    [ $tier != manual ] && [ "$YARA_WITH_SCAN" = yes ] && $R/yarascan.sh full $paths >/dev/null 2>&1
    return $rc
}

# --- quarantine ---------------------------------------------------------------------------
# Scan roots as real paths (shares are symlinks like /share/Download -> /share/CACHEDEV1_DATA/Download)
scan_roots(){ for p in $SCAN_PATHS $SCAN_MONTHLY_PATHS; do readlink -f -- "$p" 2>/dev/null; done | sort -u; }
# root_of <dir>: the scan root that contains the real path of <dir> (nothing if none)
root_of(){
    rd=$(readlink -f -- "$1" 2>/dev/null) || return 1
    scan_roots | while IFS= read -r r; do
        [ -n "$r" ] || continue
        case $rd in "$r"|"$r"/*) echo "$r"; break;; esac
    done | head -1 | grep .
}

quarantine_record(){ # $1 = scan report, $2 = listing of the quarantine folder before the scan
    # Entries are derived from what really appeared in the quarantine folder during the scan.
    # The report is only used to look up where a new quarantined file came from, and only when
    # exactly one report line names it (a crafted file name could add forged lines).
    Q=$QPKG_ROOT/quarantine; mkdir -p "$Q/.meta"; chmod 700 "$Q" "$Q/.meta"
    # shellcheck disable=SC2010  # as above
    ls -1A "$Q" 2>/dev/null | grep -v '^\.meta$' > "$QPKG_ROOT/tmp/qafter.$$"
    grep -vxF -f "$2" "$QPKG_ROOT/tmp/qafter.$$" 2>/dev/null > "$QPKG_ROOT/tmp/qnew.$$" || true
    [ -s "$2" ] || cp "$QPKG_ROOT/tmp/qafter.$$" "$QPKG_ROOT/tmp/qnew.$$"
    while IFS= read -r qn; do
        case $qn in ''|.*|*/*) continue;; esac
        [ -f "$Q/$qn" ] && [ ! -L "$Q/$qn" ] || continue
        lines=$(grep -a -F ": moved to '$Q/$qn'" "$1" 2>/dev/null; grep -a -F ": moved to '/opt/barnacle/quarantine/$qn'" "$1" 2>/dev/null)
        orig=""; root=""
        if [ "$(printf '%s\n' "$lines" | grep -c .)" = 1 ]; then
            orig=${lines%: moved to *}; shown=${orig%" (real path: '"*}
            # clamd reports "<path> (real path: '<resolved path>')": use the resolved path
            case $orig in *" (real path: '"*"')") orig=${orig##*" (real path: '"}; orig=${orig%"')"};; esac
            root=$(root_of "$(dirname -- "$orig")") || { orig=""; root=""; }
        fi
        id=$(printf '%s %s %s' "$(date +%s)" "$qn" "$orig" | md5sum | cut -c1-16)
        m=$Q/.meta/$id; mkdir -p "$m" || continue
        printf '%s' "$orig" > "$m/orig"; printf '%s' "$root" > "$m/root"; printf '%s' "$qn" > "$m/qname"
        date '+%F %T' > "$m/date"
        if [ -n "$orig" ]; then
            grep -a -F "$shown: " "$1" | grep -a ' FOUND$' | head -1 | sed 's/.*: \([^:]*\) FOUND$/\1/' | tr -cd 'A-Za-z0-9._:/+-' | cut -c1-120 > "$m/sig"
        else
            echo "unknown origin" > "$m/sig"
        fi
    done < "$QPKG_ROOT/tmp/qnew.$$"
    rm -f "$QPKG_ROOT/tmp/qafter.$$" "$QPKG_ROOT/tmp/qnew.$$"
}

quarantine(){
    Q=$QPKG_ROOT/quarantine
    case $1 in
        list)
            n=0
            for m in "$Q"/.meta/*; do
                [ -d "$m" ] || continue; n=$((n+1))
                printf '%s  %s  %s  (%s)\n' "${m##*/}" "$(cat "$m/date")" "$(sed 's/[[:cntrl:]]/?/g' "$m/orig")" "$(cat "$m/sig")"
            done
            [ $n -gt 0 ] || echo "quarantine is empty";;
        release|delete)
            id=$2
            case $id in ''|*[!0-9a-f]*) echo "invalid quarantine id"; return 1;; esac
            m=$Q/.meta/$id
            [ -d "$m" ] || { echo "no quarantine entry $id"; return 1; }
            orig=$(cat "$m/orig"); root=$(cat "$m/root" 2>/dev/null); qn=$(cat "$m/qname")
            case $qn in ''|.*|*/*) echo "bad quarantine entry"; return 1;; esac
            q=$Q/$qn
            [ -f "$q" ] && [ ! -L "$q" ] || { echo "quarantined file is missing"; return 1; }
            if [ "$1" = release ]; then
                [ -n "$orig" ] && [ -n "$root" ] || { echo "origin unknown: restore it by hand from $q"; return 1; }
                case $(basename -- "$orig") in ''|.|..) echo "bad file name"; return 1;; esac
                # the folder must still resolve to a place inside the same scanned share
                # (catches a folder swapped for a link to somewhere else after the scan)
                rd=$(readlink -f -- "$(dirname -- "$orig")" 2>/dev/null)
                case $rd in "$root"|"$root"/*) ;; *) echo "refusing: the original folder now resolves outside $root"; return 1;; esac
                case $rd in */.qpkg|*/.qpkg/*) echo "refusing to restore into an app folder"; return 1;; esac
                dest=$rd/$(basename -- "$orig")
                { [ -e "$dest" ] || [ -L "$dest" ]; } && { echo "$dest exists, not overwriting"; return 1; }
                mv -- "$q" "$dest" || return 1
                alert quarantine "released from quarantine: $dest"; echo "restored $dest"
            else
                rm -f -- "$q"; alert quarantine "deleted from quarantine: ${orig:-$qn}"; echo "deleted ${orig:-$qn}"
            fi
            rm -rf -- "$m";;
        *) echo "Usage: quarantine list|release <id>|delete <id>";;
    esac
}

case "$1" in
    start) start;;
    stop) stop;;
    restart) stop; start;;
    status) status;;
    update) setup >/dev/null; $R/bin/freshclam --stdout --foreground; $R/sigs.sh;;
    sigs) setup >/dev/null; $R/sigs.sh;;
    integrity) setup >/dev/null; shift; $R/guard.sh "${1:-check}";;
    scan) shift; load_settings; scan "$@";;
    event) shift; c=$1; shift; m=$*
           if [ "$c" = virus ] && [ -n "${CLAM_VIRUSEVENT_FILENAME:-}" ] && [ -n "${VT_API_KEY:-}" ]; then
               # clamd waits for this hook: do the (slow) VirusTotal lookup in the background
               f=$CLAM_VIRUSEVENT_FILENAME; ( alert "$c" "$m $(vt_lookup "$f")" ) >/dev/null 2>&1 &
           else alert "$c" "$m"; fi;;
    advisories) shift; $R/advisories.sh "${1:-list}";;
    exposure) shift; load_settings; $R/exposure.sh "${1:-check}";;
    disks) shift; load_settings; $R/diskhealth.sh "${@:-status}";;
    yara) shift; load_settings; $R/yarascan.sh "${@:-hits}";;
    ups) shift; load_settings; $R/ups.sh "${1:-status}";;
    backup) shift; load_settings; $R/backup.sh "${1:-status}";;
    power) shift; load_settings; $R/power.sh "${1:-status}";;
    system) shift; load_settings; $R/sysmon.sh "${1:-status}";;
    notify) shift; $R/notify.sh "${@:-test}";;
    canary) shift; load_settings; $R/canary.sh "${@:-status}";;
    health) $R/health.sh run; $R/health.sh summary;;
    posture) $R/posture.sh;;
    quarantine) shift; quarantine "$@";;
    *) echo "Usage: $0 {start|stop|restart|status|update|sigs|integrity [check|accept]|scan [--monthly|paths]|notify test|digest|canary ...|health|posture|exposure [check|report]|disks [status|check|test short|long]|yara [check|full|hits|compile]|ups [status|check]|backup [status|check]|power [status|check]|system [status|check]|advisories [check|list|components]|quarantine ...|event category msg}"; exit 1;;
esac
