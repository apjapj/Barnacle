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
CONF=/etc/config/qpkg.conf
QPKG_NAME=Barnacle
QPKG_ROOT=$(/sbin/getcfg $QPKG_NAME Install_Path -f $CONF)
[ -n "$QPKG_ROOT" ] || QPKG_ROOT=$(cd "$(dirname "$0")" && pwd)
. "$QPKG_ROOT/lib.sh"
R=/opt/barnacle
CRON=/etc/config/crontab
TAG="#_Barnacle_QPKG_"
TOOLS="clamscan clamdscan freshclam clamd clamconf clamdtop sigtool clambc clamsubmit"
PRIVATE_TOOLS="curl aide"

load_settings(){
    [ -f "$QPKG_ROOT/etc/barnacle.conf" ] || cp "$QPKG_ROOT/defaults/barnacle.conf" "$QPKG_ROOT/etc/"
    . "$QPKG_ROOT/etc/barnacle.conf"
    : "${FRESHCLAM_CHECKS:=12}" "${CLAMD_ENABLE:=yes}" "${SCAN_ACTION:=report}"
    : "${EXTRA_SIGS_SCHEDULE=45 */6 * * *}" "${INTEGRITY_SCHEDULE=15 4 * * *}"
    : "${RANSOM_SCHEDULE=*/2 * * * *}" "${HEALTH_SCHEDULE=*/15 * * * *}"
    : "${POSTURE_SCHEDULE=0 7 * * 1}" "${DIGEST_SCHEDULE=30 7 * * *}" "${DIGEST=daily}"
}

render(){ # template -> etc/ (only if the user has no copy yet)
    [ -f "$QPKG_ROOT/etc/$1" ] && return
    sed -e "s|@R@|$R|g" -e "s|@CHECKS@|$FRESHCLAM_CHECKS|g" "$QPKG_ROOT/defaults/$1" > "$QPKG_ROOT/etc/$1"
}

setup(){
    mkdir -p "$QPKG_ROOT/etc" "$QPKG_ROOT/db" "$QPKG_ROOT/log" "$QPKG_ROOT/run" "$QPKG_ROOT/tmp" "$QPKG_ROOT/quarantine"
    load_settings
    [ -L $R ] || [ ! -e $R ] || { echo "/opt/barnacle exists and is not a symlink"; exit 1; }
    ln -sfn "$QPKG_ROOT" $R
    render freshclam.conf; render clamd.conf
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
    # status page, metrics and JSON under the QTS web server: /cgi-bin/qpkg/Barnacle/
    [ -d /home/httpd/cgi-bin/qpkg ] && ln -sfn "$QPKG_ROOT/web" /home/httpd/cgi-bin/qpkg/$QPKG_NAME
}


cron_set(){
    grep -v "$TAG" $CRON > /tmp/barnacle.cron.$$
    [ -n "$SCAN_PATHS" ] && [ -n "$SCAN_SCHEDULE" ] && \
        echo "$SCAN_SCHEDULE $R/barnacle.sh scan >/dev/null 2>&1 $TAG" >> /tmp/barnacle.cron.$$
    [ -n "$SCAN_MONTHLY_PATHS" ] && [ -n "$SCAN_MONTHLY_SCHEDULE" ] && \
        echo "$SCAN_MONTHLY_SCHEDULE $R/barnacle.sh scan --monthly >/dev/null 2>&1 $TAG" >> /tmp/barnacle.cron.$$
    [ -n "$EXTRA_SIGS_SCHEDULE" ] && \
        echo "$EXTRA_SIGS_SCHEDULE $R/sigs.sh >/dev/null 2>&1 $TAG" >> /tmp/barnacle.cron.$$
    [ -n "$INTEGRITY_SCHEDULE" ] && \
        echo "$INTEGRITY_SCHEDULE $R/guard.sh check >/dev/null 2>&1 $TAG" >> /tmp/barnacle.cron.$$
    [ -n "$RANSOM_SCHEDULE" ] && \
        echo "$RANSOM_SCHEDULE $R/canary.sh check >/dev/null 2>&1 $TAG" >> /tmp/barnacle.cron.$$
    [ -n "$HEALTH_SCHEDULE" ] && \
        echo "$HEALTH_SCHEDULE $R/health.sh run >/dev/null 2>&1 $TAG" >> /tmp/barnacle.cron.$$
    [ -n "$POSTURE_SCHEDULE" ] && \
        echo "$POSTURE_SCHEDULE $R/posture.sh >/dev/null 2>&1 $TAG" >> /tmp/barnacle.cron.$$
    if [ -n "$DIGEST_SCHEDULE" ] && [ "$DIGEST" != off ]; then
        ds=$DIGEST_SCHEDULE; [ "$DIGEST" = weekly ] && ds="$(echo "$ds" | awk '{print $1, $2, "*", "*", "1"}')"
        echo "$ds $R/notify.sh digest $DIGEST >/dev/null 2>&1 $TAG" >> /tmp/barnacle.cron.$$
    fi
    cron_apply
}
cron_clear(){ grep -v "$TAG" $CRON > /tmp/barnacle.cron.$$; cron_apply; }
cron_apply(){
    if ! cmp -s /tmp/barnacle.cron.$$ $CRON; then
        cat /tmp/barnacle.cron.$$ > $CRON
        crontab $CRON && /etc/init.d/crond.sh restart >/dev/null 2>&1
    fi
    rm -f /tmp/barnacle.cron.$$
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
    alert scan "$tier scan started: $paths"
    [ $tier = manual ] || heartbeat scan start
    if [ "$CLAMD_ENABLE" = yes ] && pid_alive $QPKG_ROOT/run/clamd.pid; then
        # shellcheck disable=SC2086
        $R/bin/clamdscan --multiscan --fdpass --infected $act $SCAN_OPTS $paths > "$out" 2>&1
    else
        # shellcheck disable=SC2086
        $R/bin/clamscan -r --infected --cross-fs=no $act $SCAN_OPTS \
            --exclude-dir='/@Recycle$' --exclude-dir='/@Recently-Snapshot$' --exclude-dir='/\.@__thumb$' \
            $paths > "$out" 2>&1
    fi
    rc=$?
    n=$(grep -c ' FOUND$' "$out")
    quarantine_record "$out"
    vt=""
    if [ $rc = 1 ] && [ -n "${VT_API_KEY:-}" ]; then   # free API: 4 lookups/min
        k=0
        grep ' FOUND$' "$out" | sed 's/: [^:]* FOUND$//' | head -4 > $QPKG_ROOT/tmp/vt.$$
        while IFS= read -r f; do
            [ -f "$f" ] || f=$(awk -F'|' -v o="$f" '$3==o{print $5}' $QPKG_ROOT/quarantine/index | tail -1)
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
    return $rc
}

quarantine_record(){ # remember where moved files came from: id|date|original|signature|quarantined path
    grep -E ": moved to '" "$1" 2>/dev/null | while IFS= read -r l; do
        orig=${l%%: moved to *}; q=$(echo "$l" | sed "s/.*: moved to '\(.*\)'.*/\1/")
        sig=$(grep -F "$orig: " "$1" | grep ' FOUND$' | head -1 | sed 's/.*: \(.*\) FOUND$/\1/')
        echo "$(date +%s)$(echo "$orig" | md5sum | cut -c1-6)|$(date '+%F %T')|$orig|$sig|$q" >> $QPKG_ROOT/quarantine/index
    done
}

quarantine(){
    idx=$QPKG_ROOT/quarantine/index
    case $1 in
        list) [ -s $idx ] && awk -F'|' '{printf "%s  %s  %s  (%s)\n", $1, $2, $3, $4}' $idx || echo "quarantine is empty";;
        release|delete)
            line=$(grep "^$2|" $idx 2>/dev/null) || { echo "no quarantine entry $2"; return 1; }
            orig=$(echo "$line" | cut -d'|' -f3); q=$(echo "$line" | cut -d'|' -f5)
            case $q in "$QPKG_ROOT"/quarantine/*|/opt/barnacle/quarantine/*) ;; *) echo "bad quarantine path"; return 1;; esac
            if [ "$1" = release ]; then
                [ -e "$orig" ] && { echo "$orig exists, not overwriting"; return 1; }
                mkdir -p "$(dirname "$orig")" && mv "$q" "$orig" || return 1
                alert quarantine "released from quarantine: $orig"; echo "restored $orig"
            else
                rm -f -- "$q"; alert quarantine "deleted from quarantine: $orig"; echo "deleted $orig"
            fi
            grep -v "^$2|" $idx > $idx.new; mv $idx.new $idx;;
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
           [ "$c" = virus ] && [ -n "${CLAM_VIRUSEVENT_FILENAME:-}" ] && m="$m $(vt_lookup "$CLAM_VIRUSEVENT_FILENAME")"
           alert "$c" "$m";;
    notify) shift; $R/notify.sh "${@:-test}";;
    canary) shift; $R/canary.sh "${1:-status}";;
    health) $R/health.sh run; $R/health.sh summary;;
    posture) $R/posture.sh;;
    quarantine) shift; quarantine "$@";;
    *) echo "Usage: $0 {start|stop|restart|status|update|sigs|integrity [check|accept]|scan [--monthly|paths]|notify test|digest|canary ...|health|posture|quarantine ...|event category msg}"; exit 1;;
esac
