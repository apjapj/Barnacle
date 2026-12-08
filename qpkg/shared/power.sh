#!/bin/sh
# Raspberry Pi power and heat: the firmware's own throttle record (vcgencmd get_throttled).
# A weak USB supply or a thin cable is the most common cause of odd Pi crashes and corrupted SD
# cards, and the Pi usually publishes no supply voltage at all, so this is the signal that counts.
# Ported from WattPulse's vcgencmd reader (same author, MIT), rewritten for POSIX sh.
#   power.sh check     read the flags, alert on changes (POWER_SCHEDULE, every 5 minutes)
#   power.sh status    readable report
#   power.sh vars      key=value summary for health.sh
#
# get_throttled is a bitmask (raspberrypi.com/documentation/computers/os.html, get_throttled);
# bits 16-19 are sticky until the next reboot:
#   bit 0  under-voltage now               bit 16  under-voltage has occurred
#   bit 1  ARM frequency capped now        bit 17  frequency capping has occurred
#   bit 2  throttled now                   bit 18  throttling has occurred
#   bit 3  soft temperature limit now      bit 19  soft temperature limit has occurred
# (Typical weak supply: 0x50005 while it happens, 0x50000 afterwards.)
# Alerts: error when under-voltage is happening now; warning once per boot for under-voltage or
# throttling that happened since boot, and while the thermal limit is active; info when it clears.
# On machines without vcgencmd (a QNAP, a PC) this module stays silent.
R=${BARNACLE_DIR:-/opt/barnacle}   # BARNACLE_DIR is for the tests only
. $R/lib.sh
P=$QPKG_ROOT/run/power; mkdir -p "$P"; chmod 700 "$P"

vcgencmd_bin(){
    b=$(command -v vcgencmd 2>/dev/null)
    [ -n "$b" ] || for c in /usr/bin/vcgencmd /opt/vc/bin/vcgencmd; do [ -x "$c" ] && { b=$c; break; }; done
    [ -n "$b" ] && echo "$b"
}
boot_id(){ cat "${BARNACLE_BOOT_ID_FILE:-/proc/sys/kernel/random/boot_id}" 2>/dev/null || echo unknown; }

# get_throttled -> decimal bitmask on stdout; fails when unreadable (no vcgencmd, or no access:
# some firmware builds allow it only for root or the video group, and say "error")
read_bits(){
    b=$(vcgencmd_bin) || return 2
    raw=$("$b" get_throttled 2>/dev/null) || return 1
    raw=${raw#throttled=}; raw=${raw#0x}; raw=${raw#0X}
    case $raw in ''|*[!0-9a-fA-F]*) return 1;; esac
    [ ${#raw} -le 8 ] || return 1
    echo $(( 0x$raw ))
}
read_temp(){ # degrees C, integer
    b=$(vcgencmd_bin) && t=$("$b" measure_temp 2>/dev/null) && t=${t#temp=} && t=${t%%.*} && t=${t%%\'*} \
        && case $t in ''|*[!0-9]*) ;; *) echo "$t"; return;; esac
    t=$(cat /sys/class/thermal/thermal_zone0/temp 2>/dev/null) && case $t in ''|*[!0-9]*) ;; *) echo $(( t / 1000 ));; esac
}
bit(){ [ $(( $1 & $2 )) -ne 0 ] && echo 1 || echo 0; }

check(){
    bits=$(read_bits); rc=$?
    if [ $rc -eq 2 ]; then echo none > "$P/state"; return 0; fi
    if [ $rc -ne 0 ]; then echo unreadable > "$P/state"; return 0; fi
    temp=$(read_temp)
    uv_now=$(bit "$bits" 1); cap_now=$(bit "$bits" 2); thr_now=$(bit "$bits" 4); th_now=$(bit "$bits" 8)
    uv_seen=$(bit "$bits" 65536); cap_seen=$(bit "$bits" 131072); thr_seen=$(bit "$bits" 262144); th_seen=$(bit "$bits" 524288)
    {
        echo "bits=$bits"; echo "hex=$(printf '0x%05X' "$bits")"; echo "temp=$temp"
        echo "uv_now=$uv_now"; echo "uv_seen=$uv_seen"; echo "cap_now=$cap_now"; echo "cap_seen=$cap_seen"
        echo "th_now=$th_now"; echo "th_seen=$th_seen"; echo "thr_now=$thr_now"; echo "thr_seen=$thr_seen"
    } > "$P/current"
    now > "$P/last"
    old=$(cat "$P/state" 2>/dev/null)
    # what was already reported this boot (the sticky bits stay set until a reboot)
    bid=$(boot_id); [ "$(cat "$P/boot" 2>/dev/null)" = "$bid" ] || { echo "$bid" > "$P/boot"; : > "$P/reported"; }
    once(){ grep -qx "$1" "$P/reported" 2>/dev/null && return 1; echo "$1" >> "$P/reported"; }

    if [ "$uv_now" = 1 ]; then
        state=undervoltage
        [ "$old" = undervoltage ] || alert power "Under-voltage NOW: the power supply cannot hold 5 V${temp:+ (CPU $temp C)}. Use the official supply or a better USB cable; under-voltage corrupts SD cards. (get_throttled $(printf '0x%05X' "$bits"))"
        once uv-seen >/dev/null
    elif [ "$th_now" = 1 ]; then
        state=thermal
        [ "$old" = thermal ] || alert power-warning "Thermal limit active: the CPU is slowed down to cool off${temp:+ ($temp C)}. Check the case, fan or heatsink."
    else
        state=ok
        case $old in undervoltage|thermal) alert power-ok "Power and temperature back to normal${temp:+ (CPU $temp C)}";; esac
        if [ "$uv_seen" = 1 ] && once uv-seen; then
            alert power-warning "Under-voltage happened since the last reboot (not now). The supply or cable is marginal: it dips under load. (get_throttled $(printf '0x%05X' "$bits"))"
        fi
    fi
    if [ "$uv_seen" = 0 ] && { [ "$thr_seen" = 1 ] || [ "$th_seen" = 1 ]; } && once throttle-seen; then
        alert power-warning "The CPU was throttled since the last reboot without under-voltage, so by heat$( [ -n "$temp" ] && echo " (now $temp C)"). Check the case, fan or heatsink."
    fi
    echo "$state" > "$P/state"
}

vars(){
    echo "power_state=$(cat "$P/state" 2>/dev/null || echo none)"
    for k in temp uv_now uv_seen thr_seen; do
        v=$(sed -n "s/^$k=//p" "$P/current" 2>/dev/null); case $v in ''|*[!0-9]*) v=-1;; esac
        echo "power_$k=$v"
    done
    echo "power_last=$(cat "$P/last" 2>/dev/null || echo 0)"
}

status(){
    case $(cat "$P/state" 2>/dev/null) in
        none|'') echo "No Raspberry Pi firmware (vcgencmd) found: nothing to check."; return 0;;
        unreadable) echo "vcgencmd is installed but get_throttled could not be read (Barnacle needs root or the video group)."; return 0;;
    esac
    g(){ sed -n "s/^$1=//p" "$P/current"; }
    yn(){ [ "$(g "$1")" = 1 ] && echo "$2" || echo "$3"; }
    echo "State             $(cat "$P/state")   (get_throttled $(g hex))"
    echo "CPU temperature   $(g temp) C"
    echo "Under-voltage     $(yn uv_now NOW 'not now'), $(yn uv_seen 'happened since boot' 'not since boot')"
    echo "Throttling        $(yn thr_now NOW 'not now'), $(yn thr_seen 'happened since boot' 'not since boot')"
    echo "Soft temp. limit  $(yn th_now NOW 'not now'), $(yn th_seen 'happened since boot' 'not since boot')"
    echo "Frequency capped  $(yn cap_now NOW 'not now'), $(yn cap_seen 'happened since boot' 'not since boot')"
}

case "$1" in
    check) check;;
    status) [ -f "$P/state" ] || check; status;;
    vars) vars;;
    *) echo "Usage: $0 {check|status|vars}"; exit 1;;
esac
