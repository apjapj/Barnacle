#!/bin/sh
# NAS system temperature and fans, as QTS reports them (getsysinfo). A stopped fan in a rackmount
# or a clogged filter shows up here hours before disks get hot or the NAS shuts itself down.
#   sysmon.sh check            read, alert on changes, keep history (SYSMON_SCHEDULE, every 5 min)
#   sysmon.sh status           readable report
#   sysmon.sh vars             key=value summary for health.sh
#   sysmon.sh svg <days> temp|fan <title>   history chart for the status page
#
# Alerts (each when it starts, and info when it is over):
#   error    a fan below SYS_FAN_MIN_RPM (default 500; 0 = stopped), read twice in a row so a
#            single odd reading does not alert
#   warning  system temperature above SYS_TEMP_MAX (default 55 C) or CPU above CPU_TEMP_MAX
#            (default 85 C); back to normal 3 degrees below the limit
# Redundant power supplies (the -RP models) are not covered: QTS exposes no command for them.
R=${BARNACLE_DIR:-/opt/barnacle}   # BARNACLE_DIR is for the tests only
. $R/lib.sh
S=$QPKG_ROOT/run/sys; mkdir -p "$S"; chmod 700 "$S"

num(){ sed -n 's/^ *\([0-9][0-9]*\).*/\1/p' | head -1; }   # "39 C/102 F" -> 39, "6382 RPM" -> 6382
have_sysinfo(){ command -v getsysinfo >/dev/null 2>&1; }

read_sys(){
    have_sysinfo || return 2
    st=$(getsysinfo systmp 2>/dev/null | num); ct=$(getsysinfo cputmp 2>/dev/null | num)
    nf=$(getsysinfo sysfannum 2>/dev/null | num)
    [ -n "$st$ct$nf" ] || return 1
    {
        echo "systemp=$st"; echo "cputemp=$ct"; echo "fans=${nf:-0}"
        i=1; while [ "$i" -le "${nf:-0}" ] && [ "$i" -le 16 ]; do
            echo "fan$i=$(getsysinfo sysfan "$i" 2>/dev/null | num)"; i=$((i+1))
        done
    } > "$S/current.new"
    mv "$S/current.new" "$S/current"
}
get(){ sed -n "s/^$1=//p" "$S/current" 2>/dev/null | head -1; }
flag(){ [ -f "$S/$1" ]; }

check(){
    read_sys; rc=$?
    [ $rc -eq 2 ] && { echo none > "$S/state"; return 0; }
    [ $rc -eq 0 ] || { echo unreadable > "$S/state"; return 0; }
    now > "$S/last"
    min=${SYS_FAN_MIN_RPM:-500}
    i=1; nf=$(get fans)
    while [ "$i" -le "${nf:-0}" ] && [ "$i" -le 16 ]; do
        r=$(get "fan$i")
        if [ -n "$r" ] && [ "$r" -lt "$min" ]; then
            # twice in a row before alerting: one odd reading is not a dead fan
            if flag "fan$i.low"; then
                flag "fan$i.alerted" || { alert fan "System fan $i runs at $r RPM (minimum $min): it has stopped or is failing. Replace it soon; the disks and CPU depend on it."; touch "$S/fan$i.alerted"; }
            else touch "$S/fan$i.low"; fi
        else
            flag "fan$i.alerted" && alert fan-ok "System fan $i is running again ($r RPM)"
            rm -f "$S/fan$i.low" "$S/fan$i.alerted"
        fi
        i=$((i+1))
    done
    temp_check systemp "${SYS_TEMP_MAX:-55}" "System temperature"
    temp_check cputemp "${CPU_TEMP_MAX:-85}" "CPU temperature"
    # history every 10 minutes: epoch|series|value, two files (temperatures, fans), 90 days
    l=$(tail -1 "$S/temps" 2>/dev/null | cut -d'|' -f1)
    if [ $(( $(now) - ${l:-0} )) -ge 600 ]; then
        t=$(now)
        for k in systemp cputemp; do v=$(get $k); [ -n "$v" ] && echo "$t|$( [ $k = systemp ] && echo system || echo cpu)|$v" >> "$S/temps"; done
        i=1; while [ "$i" -le "${nf:-0}" ] && [ "$i" -le 16 ]; do v=$(get "fan$i"); [ -n "$v" ] && echo "$t|fan$i|$v" >> "$S/fans"; i=$((i+1)); done
        for f in temps fans; do
            [ -f "$S/$f" ] && awk -F'|' -v c=$(( t - 90*86400 )) '$1 >= c' "$S/$f" > "$S/$f.new" && mv "$S/$f.new" "$S/$f"
        done
    fi
    state > "$S/state"
}

temp_check(){ # key limit label
    v=$(get "$1"); [ -n "$v" ] || return 0
    if [ "$v" -gt "$2" ]; then
        flag "$1.hot" || { alert sys-temp "$3 is $v C (limit $2 C). Check fans, dust filters and the room temperature."; touch "$S/$1.hot"; }
    elif flag "$1.hot" && [ "$v" -le $(( $2 - 3 )) ]; then
        alert sys-temp-ok "$3 back to $v C"; rm -f "$S/$1.hot"
    fi
}

state(){ # ok | fan | hot | none | unreadable
    for f in "$S"/fan*.alerted; do [ -f "$f" ] && { echo fan; return; }; done
    if flag systemp.hot || flag cputemp.hot; then echo hot; else echo ok; fi
}

vars(){
    echo "sys_state=$(cat "$S/state" 2>/dev/null || echo none)"
    for k in systemp cputemp fans; do v=$(get $k); case $v in ''|*[!0-9]*) v=-1;; esac; echo "sys_$k=$v"; done
    lo=-1; i=1; nf=$(get fans)
    while [ "$i" -le "${nf:-0}" ] && [ "$i" -le 16 ]; do
        v=$(get "fan$i"); case $v in ''|*[!0-9]*) ;; *) { [ "$lo" -lt 0 ] || [ "$v" -lt "$lo" ]; } && lo=$v;; esac; i=$((i+1))
    done
    echo "sys_fan_min_rpm=$lo"
}

status(){
    case $(cat "$S/state" 2>/dev/null) in
        none|'') echo "QTS system sensors (getsysinfo) not found."; return 0;;
        unreadable) echo "getsysinfo gave no temperatures or fans."; return 0;;
    esac
    echo "System temperature  $(get systemp) C (limit ${SYS_TEMP_MAX:-55} C)"
    echo "CPU temperature     $(get cputemp) C (limit ${CPU_TEMP_MAX:-85} C)"
    i=1; nf=$(get fans)
    while [ "$i" -le "${nf:-0}" ] && [ "$i" -le 16 ]; do
        printf 'Fan %-16s %s RPM%s\n' "$i" "$(get "fan$i")" "$(flag "fan$i.alerted" && echo '  STOPPED/FAILING')"; i=$((i+1))
    done
}

case "$1" in
    check) check;;
    status) [ -f "$S/state" ] || check; status;;
    vars) vars;;
    svg) case $3 in temp) f=temps;; fan) f=fans;; *) exit 1;; esac; svg_chart "$S/$f" "${2:-7}" 3 "$4";;
    *) echo "Usage: $0 {check|status|vars|svg <days> temp|fan <title>}"; exit 1;;
esac
