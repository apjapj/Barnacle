#!/bin/sh
# QNAP integrity watchdog: an open-source stand-in for the checks QNAP Malware Remover does.
#   guard.sh check    compare against the baseline, report to the QTS event log
#   guard.sh accept   take the current state as the new baseline (after a firmware/app update)
# Two parts:
#   1. AIDE: SHA-256 of config files, CGI, system binaries, app scripts (see etc/aide.conf)
#   2. state snapshots diffed as text: autorun.sh on the boot flash, live crontab, apps,
#      users, listening ports, UPnP forwards, autorun setting
# Plus live process checks that need no baseline (programs running from /tmp, miners).
R=${BARNACLE_DIR:-/opt/barnacle}   # BARNACLE_DIR is for the tests only
. $R/lib.sh
I=$R/integrity
ST=$I/state
BL=$I/baseline
CFG=$(readlink -f /etc/config)
mkdir -p "$ST" "$BL" "$R/log"

aide(){ $R/bin/aide --config="$I/aide.conf" "$@"; }

render_aide_conf(){
    apache=$(readlink -f /usr/local/apache/bin 2>/dev/null)
    scripts=$(awk -F' = ' '/^Shell = /{print $2}' /etc/config/qpkg.conf | while read -r s; do
        [ -f "$s" ] || continue
        case $s in ($QPKG_ROOT/*) continue;; esac   # Barnacle's own files change by design
        echo "$(readlink -f "$s" | sed 's/[.[\\*^$()+?{|]/\\&/g')\$ QTS"
    done)
    src=$I/aide.conf.template; [ -f "$R/etc/aide.conf" ] && src=$R/etc/aide.conf
    [ -f "$src" ] || src=$R/defaults/aide.conf
    sed -e "s|@R@|$(readlink -f $R)|g" -e "s|@CFG@|$CFG|g" -e "s|@APACHE@|${apache:-/usr/local/apache/bin}|g" "$src" |
        awk -v s="$scripts" '$0=="@QPKG_SCRIPTS@"{print s; next} {print}' > "$I/aide.conf"
}

snapshot(){
    # autorun.sh lives on the boot flash; mount it read-only just long enough to copy it
    boot=$(/sbin/hal_app --get_boot_pd port_id=0 2>/dev/null)
    # private mount point (not /tmp, where another user could plant a symlink)
    m=$QPKG_ROOT/run/flash; : > "$ST/autorun.sh"
    [ -L "$m" ] && rm -f "$m"
    umount "$m" 2>/dev/null
    if [ -n "$boot" ] && mkdir -p $m && mount -t ext2 -o ro "${boot}6" $m 2>/dev/null; then
        [ -f $m/autorun.sh ] && cat $m/autorun.sh > "$ST/autorun.sh"
        umount $m
    fi
    rmdir $m 2>/dev/null
    echo "Autorun=$(/sbin/getcfg Misc Autorun -d unset -f /etc/config/uLinux.conf)" > "$ST/settings.txt"
    # the cron table actually loaded (malware sometimes edits only this copy)
    crontab -l 2>/dev/null | grep -vE '^\s*#' | sort > "$ST/crontab-live.txt"
    # installed apps: name, version, enabled, path
    awk -F' = ' '/^\[/{n=$0} /^(Version|Enable|Install_Path) = /{v[n]=v[n] " " $1 "=" $2} END{for (k in v) print k v[k]}' \
        /etc/config/qpkg.conf | sort > "$ST/apps.txt"
    awk -F: '{print $1 ":" $3 ":" $4 ":" $7}' /etc/passwd | sort > "$ST/users.txt"
    # listening ports (protocol, address:port, program)
    netstat -tulnp 2>/dev/null | awk 'NR>2 && ($1 ~ /^(tcp|udp)/){p=$NF; sub(/^[0-9]+\//,"",p); print $1, $4, p}' | sort -u > "$ST/ports.txt"
    /sbin/getcfg UPnP_Global Enable -d FALSE -f /etc/config/upnpc.conf > "$ST/upnp.txt"
    grep -E '^\[SVC_' -A3 /etc/config/upnpc.conf 2>/dev/null >> "$ST/upnp.txt"
}

process_check(){ # live checks, reported as errors
    out=""
    for p in /proc/[0-9]*; do
        exe=$(readlink "$p/exe" 2>/dev/null) || continue
        case $exe in
            /tmp/*|/var/tmp/*|/dev/shm/*|*" (deleted)") ;;
            *) continue;;
        esac
        case $exe in $QPKG_ROOT/*) continue;; esac
        out="$out\n  pid ${p#/proc/}: $exe ($(tr '\0' ' ' < $p/cmdline 2>/dev/null | cut -c1-120))"
    done
    m=$(ps 2>/dev/null | grep -iE 'xmrig|xmr-stak|minerd|kdevtmpfsi|kinsing|cpuminer|nanominer|t-rex|\.xmr' | grep -v grep)
    [ -n "$m" ] && out="$out\n  miner-like process: $m"
    printf "%b" "$out" | sed '/^$/d'
}

# --- Barnacle's own files --------------------------------------------------------------
# AIDE skips Barnacle's folder (its databases and logs change all the time), but its scripts,
# web pages, binaries and settings run as root, so they get a fingerprint list of their own.
self_files(){
    for f in "$QPKG_ROOT"/*.sh "$QPKG_ROOT"/VERSION "$QPKG_ROOT"/BARNACLE_VERSION "$QPKG_ROOT"/bin/_wrapper \
             "$QPKG_ROOT"/libexec/* "$QPKG_ROOT"/lib/* "$QPKG_ROOT"/web/* "$QPKG_ROOT"/defaults/* "$QPKG_ROOT"/etc/*.conf \
             "$QPKG_ROOT"/etc/ca-certificates.crt "$QPKG_ROOT"/etc/certs/*; do
        [ -f "$f" ] && [ ! -L "$f" ] && echo "$f"
    done
}
# fingerprint of qpkg.conf *without* Barnacle's own section: lets the nightly check tell
# Barnacle's own update apart from changes to other apps
others_hash(){ awk '/^\[/{f=($0=="[Barnacle]")} !f' /etc/config/qpkg.conf | sha256sum | cut -c1-64; }

self_snapshot(){
    self_files | while IFS= read -r f; do echo "$(sha256sum "$f" | cut -d' ' -f1) ${f#$QPKG_ROOT/}"; done
    # the web link and the command links must point into Barnacle
    echo "link web $(readlink /home/httpd/cgi-bin/qpkg/Barnacle 2>/dev/null)"
    echo "link opt $(readlink /opt/barnacle 2>/dev/null)"
}
self_accept(){
    [ -f "$I/self.version" ] && cp "$I/self.version" "$I/self.version.prev"
    self_snapshot > "$I/self.sha256.new" && mv "$I/self.sha256.new" "$I/self.sha256"
    rm -f "$I/self.alerted"
    cat "$QPKG_ROOT/BARNACLE_VERSION" > "$I/self.version" 2>/dev/null
}
self_check(){
    if [ ! -s "$I/self.sha256" ]; then
        self_accept
        [ -f "$I/initialized" ] && alert integrity "Barnacle's own fingerprint list was missing and has been recreated; changes made before now cannot be detected"
        return 0
    fi
    v=$(cat "$QPKG_ROOT/BARNACLE_VERSION" 2>/dev/null)
    if [ "$v" != "$(cat "$I/self.version" 2>/dev/null)" ]; then
        # package upgrade: QTS records the installed version in qpkg.conf; both must agree
        if [ "$(/sbin/getcfg Barnacle Version -f /etc/config/qpkg.conf)" = "$v" ]; then
            self_accept
            # the update changed QTS's app list (qpkg.conf) and Barnacle's own state snapshot; ask the
            # user to confirm instead of accepting silently (QTS offers no prompt during an update)
            if [ -f "$I/aide.db.gz" ] && [ ! -f "$I/update-pending" ]; then
                { echo "version=$v"; echo "from=$(cat "$I/self.version.prev" 2>/dev/null)"; echo "time=$(date +%s)"; } > "$I/update-pending"
                alert update-review "Barnacle was updated to $v. Please confirm the integrity baseline on the status page (button 'Accept update changes'); until then the nightly check reports Barnacle's own update changes as information only."
            fi
            return 0
        fi
        alert integrity "Barnacle's version file says $v but QTS has $(/sbin/getcfg Barnacle Version -f /etc/config/qpkg.conf) installed"
    fi
    self_snapshot > "$I/self.now"
    ch=$(awk 'NR==FNR{a[$2]=$1; next} {b[$2]=$1} END{
            for (k in a) { if (!(k in b)) print "removed " k; else if (a[k]!=b[k]) print "changed " k }
            for (k in b) if (!(k in a)) print "added " k }' "$I/self.sha256" "$I/self.now" | sort)
    rm -f "$I/self.now"
    if [ -n "$ch" ]; then
        # same finding again at most once a day (self_check also runs every 15 minutes)
        k=$(echo "$ch" | md5sum | cut -c1-16); la=$(cat "$I/self.alerted" 2>/dev/null)
        [ "${la%% *}" = "$k" ] && [ $(( $(date +%s) - ${la##* } )) -lt 86400 ] && return 1
        echo "$k $(date +%s)" > "$I/self.alerted"
        # settings in etc/ are expected to change now and then; everything else should not
        prog=$(echo "$ch" | grep -v ' etc/' | head -10 | tr '\n' ';')
        conf=$(echo "$ch" | grep ' etc/' | head -10 | tr '\n' ';')
        [ -n "$prog" ] && alert integrity "Barnacle's own program files changed: $prog Reinstall the package if you did not change them; if expected run: /opt/barnacle/barnacle.sh integrity accept"
        [ -n "$conf" ] && alert integrity "Barnacle settings changed: $conf If expected run: /opt/barnacle/barnacle.sh integrity accept"
        return 1
    fi
    return 0
}

accept(){
    render_aide_conf; snapshot
    rm -rf "$BL" && mkdir -p "$BL" && cp -a "$ST/." "$BL/"
    aide --init >/dev/null 2>&1; rc=$?
    if [ $rc -ne 0 ] || [ ! -f "$I/aide.db.new.gz" ]; then echo "aide --init failed ($rc)"; alert integrity "baseline could not be created"; exit 1; fi
    mv "$I/aide.db.new.gz" "$I/aide.db.gz"
    date '+%F %T' > "$I/baseline-date"
    others_hash > "$I/qpkgconf-others.sha256"
    rm -f "$I/update-pending"
    self_accept
    touch "$I/initialized"
    alert integrity-ok "baseline recorded"
    echo "baseline recorded"
}

check(){
    if [ ! -f "$I/aide.db.gz" ]; then
        # first run is normal; a missing database after that may mean someone removed it
        [ -f "$I/initialized" ] && alert integrity "the integrity baseline was missing and has been recreated; changes made before now cannot be detected"
        accept; exit 0
    fi
    self_check
    render_aide_conf; snapshot
    rep=$R/log/integrity-$(date +%Y%m%d-%H%M%S).log
    {
        echo "Integrity check $(date '+%F %T'), baseline from $(cat $I/baseline-date 2>/dev/null)"
        echo; echo "== State differences (baseline -> now)"
        diff -r "$BL" "$ST" 2>&1 | grep -vE '^(diff|Only in .* : No such)' ; true
        echo; echo "== File changes (AIDE)"
        aide --check 2>&1; echo "aide exit $?" 
        echo; echo "== Processes"
    } > "$rep"
    procs=$(process_check); echo "${procs:-  none suspicious}" >> "$rep"
    # names of the state files that differ ("Files <bl>/x and <st>/x differ", "Only in <dir>: x")
    statediff=$(diff -rq "$BL" "$ST" 2>/dev/null | sed -n -e "s|^Files $BL/\(.*\) and .* differ\$|\1|p" -e 's|^Only in [^:]*: ||p' | tr '\n' ' ' | sed 's/ *$//')
    aidesum=$(grep -E '^[fdl][^:]*: /' "$rep" | sed 's|^[^:]*: ||' | head -8 | tr '\n' ' ')
    naide=$(grep -cE '^(f|d|l)[^:]*: ' "$rep")
    if [ -n "$procs" ]; then
        alert process "suspicious process(es) running: $(echo "$procs" | head -3 | tr -s " " | tr "\n" ";"), report: $rep"
    fi
    # after a Barnacle update awaiting confirmation: changes the update itself causes are information
    expected=""; unexpected_state=$statediff; unexpected_files=$(grep -E '^[fdl][^:]*: /' "$rep" | sed 's|^[^:]*: ||')
    if [ -f "$I/update-pending" ]; then
        uv=$(sed -n 's/^version=//p' "$I/update-pending")
        # state: apps.txt may differ only in Barnacle's own line
        # (BusyBox diff writes unified format: changed lines start with - or +; ---/+++ are headers)
        if diff "$BL/apps.txt" "$ST/apps.txt" 2>/dev/null | grep -E '^[-+]([^-+]|$)' | grep -qvE '^[-+]\[Barnacle\] '; then :; else
            unexpected_state=$(echo "$statediff" | tr ' ' '\n' | grep -vx 'apps.txt' | tr '\n' ' ' | sed 's/ *$//'); expected="$expected app list;"; fi
        # files: qpkg.conf counts as expected only if nothing outside Barnacle's section changed;
        # Barnacle's own state snapshot of the app list follows the line above
        qc=$(readlink -f /etc/config/qpkg.conf)
        if [ "$(others_hash)" = "$(cat "$I/qpkgconf-others.sha256" 2>/dev/null)" ]; then
            unexpected_files=$(echo "$unexpected_files" | grep -vxF "$qc"); expected="$expected qpkg.conf (Barnacle section);"
        fi
        case $expected in *"app list"*) unexpected_files=$(echo "$unexpected_files" | grep -vxF "$(readlink -f "$ST")/apps.txt");; esac
        naide=$(echo "$unexpected_files" | grep -c '^/'); statediff=$unexpected_state
        aidesum=$(echo "$unexpected_files" | grep '^/' | head -8 | tr '\n' ' ')
        echo; echo "== Barnacle $uv update (awaiting confirmation): expected changes:${expected:- none}" >> "$rep"
    fi
    if [ -z "$statediff" ] && [ "$naide" -eq 0 ] && [ -f "$I/update-pending" ]; then
        alert integrity-pending "only changes from the Barnacle $uv update; please confirm them on the status page ('Accept update changes'). Report: $rep"
        status=0
    elif [ -n "$statediff" ] || [ "$naide" -gt 0 ]; then
        alert integrity "changes since baseline (${statediff:+state: $statediff; }files: $naide${aidesum:+ $aidesum}), report: $rep. If expected run: /opt/barnacle/barnacle.sh integrity accept"
        status=1
    else
        [ -z "$procs" ] && alert integrity-ok "no changes"
        status=0
    fi
    ls -1t $R/log/integrity-*.log 2>/dev/null | tail -n +31 | xargs rm -f
    cat "$rep"
    return $status
}

case "$1" in
    self-check) [ -f "$I/aide.db.gz" ] && self_check;;
    check) check;;
    accept|init) accept;;
    *) echo "Usage: $0 {check|accept|self-check}"; exit 1;;
esac
