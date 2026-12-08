#!/bin/sh
# UPS monitoring. QTS talks to the UPS through NUT (upsd + a driver for USB UPSes, or a remote
# NUT server when the NAS is a network UPS client); Barnacle reads the same values with upsc.
#   ups.sh check     read the UPS and alert on changes (UPS_SCHEDULE, every minute)
#   ups.sh status    readable report
#   ups.sh vars      key=value summary for health.sh
#
# Alerts (each when the state changes, plus "battery needs replacing" once a week while it lasts):
#   error    on battery (power cut); battery low; UPS stopped answering after it had worked
#   warning  the UPS asks for a battery replacement; overload; runtime below UPS_RUNTIME_MIN minutes
#   info     power back
# QTS itself still decides when to shut down (Control Panel > Hardware > Power > UPS).
R=${BARNACLE_DIR:-/opt/barnacle}   # BARNACLE_DIR is for the tests only
. $R/lib.sh
U=$QPKG_ROOT/run/ups; mkdir -p "$U"; chmod 700 "$U"
UPSC=$(command -v upsc 2>/dev/null || echo /usr/local/ups/bin/upsc)

# the UPS to read: UPS_NAME (name or name@host), else the first one the local upsd knows
target(){
    [ -n "${UPS_NAME:-}" ] && { echo "$UPS_NAME"; return; }
    n=$("$UPSC" -l localhost 2>/dev/null | head -1)
    [ -n "$n" ] && echo "$n@localhost"
}

# readings -> $U/current (key=value, only safe characters)
read_ups(){
    t=$(target) || return 1; [ -n "$t" ] || return 1
    "$UPSC" "$t" 2>/dev/null | sed -n 's/^\([a-z][a-z0-9.]*\): *\(.*\)$/\1=\2/p' | tr -cd 'A-Za-z0-9.=:/ !%_+\n-' | sed 's/ *$//' > "$U/current.new"
    [ -s "$U/current.new" ] || { rm -f "$U/current.new"; return 1; }
    echo "ups.target=$t" >> "$U/current.new"
    mv "$U/current.new" "$U/current"
}
get(){ sed -n "s/^$1=//p" "${2:-$U/current}" 2>/dev/null | head -1; }
flag(){ get ups.status "${2:-$U/current}" | tr ' ' '\n' | grep -qx "$1"; }
model(){ m="$(get device.mfr) $(get device.model)"; [ "$m" = " " ] && m="$(get ups.mfr) $(get ups.model)"; echo "$m" | sed 's/  */ /g; s/^ //; s/ $//'; }
mins(){ r=$(get battery.runtime); case $r in ''|*[!0-9]*) echo "?";; *) echo $(( r / 60 ));; esac; }

check(){
    [ -x "$UPSC" ] || return 0
    old=$U/last; [ -f "$old" ] || : > "$old"
    if ! read_ups; then
        # never seen one: nothing to say. Seen before: say it once.
        if [ -s "$old" ] && [ ! -f "$U/lost" ]; then
            touch "$U/lost"
            alert ups-power "UPS $(get ups.target "$old") stopped answering (USB cable, driver or network UPS server). Power cuts will not be noticed until it is back."
        fi
        return 0
    fi
    [ -f "$U/lost" ] && { rm -f "$U/lost"; alert ups-ok "UPS $(model) answers again"; }
    now > "$U/last_read"
    name=$(model); ch=$(get battery.charge); rt=$(mins)
    if flag OB && ! flag OB "$old"; then
        alert ups-power "Power cut: NAS running on UPS battery ($name), charge ${ch:-?}%, about $rt min left. QTS shuts down according to its UPS settings."
        now > "$U/onbatt_since"
    elif flag OL && flag OB "$old"; then
        s=$(cat "$U/onbatt_since" 2>/dev/null || now)
        alert ups-ok "Power is back after $(( ( $(now) - s ) / 60 )) min on battery; UPS charge ${ch:-?}%"
        rm -f "$U/onbatt_since"
    fi
    flag LB && ! flag LB "$old" && alert ups-power "UPS battery LOW ($name, charge ${ch:-?}%, about $rt min left): shutdown is imminent"
    if flag RB; then
        w=$(cat "$U/rb_alerted" 2>/dev/null || echo 0)
        if ! flag RB "$old" || [ $(( $(now) - w )) -gt 604800 ]; then
            alert ups-battery "UPS $name asks for a battery replacement$( a=$(get ups.alarm); [ -n "$a" ] && echo " ($a)"). With a worn battery it may not carry the NAS through a power cut; runtime now about $rt min. $(d=$(get battery.mfr.date); [ -n "$d" ] && echo "UPS made $d.")"
            now > "$U/rb_alerted"
        fi
    else rm -f "$U/rb_alerted"; fi
    flag OVER && ! flag OVER "$old" && alert ups-battery "UPS $name is overloaded (load $(get ups.load)%): it may not hold the NAS on battery"
    lim=${UPS_RUNTIME_MIN:-5}; r=$(get battery.runtime)
    if flag OL && [ -n "$r" ] && [ "$r" -lt $(( lim * 60 )) ] 2>/dev/null && [ "$(get battery.charge)" -ge 90 ] 2>/dev/null; then
        [ -f "$U/short" ] || { alert ups-battery "UPS $name runs only about $rt min on a full battery (limit $lim min). The battery is wearing out or the load is too high."; touch "$U/short"; }
    else rm -f "$U/short"; fi
    cp "$U/current" "$old"
    # history every 10 minutes: epoch|charge|runtime_s|load|input_v
    l=$(tail -1 "$U/history" 2>/dev/null | cut -d'|' -f1)
    if [ $(( $(now) - ${l:-0} )) -ge 600 ]; then
        echo "$(now)|$(get battery.charge)|$(get battery.runtime)|$(get ups.load)|$(get input.voltage)" >> "$U/history"
        awk -F'|' -v c=$(( $(now) - 90*86400 )) '$1 >= c' "$U/history" > "$U/history.new" && mv "$U/history.new" "$U/history"
    fi
}

state(){ # ok | battery | onbattery | lowbattery | lost | none
    [ -s "$U/current" ] || { echo none; return; }
    [ -f "$U/lost" ] && { echo lost; return; }
    if flag LB; then echo lowbattery; elif flag OB; then echo onbattery; elif flag RB || flag OVER || [ -f "$U/short" ]; then echo battery; else echo ok; fi
}

vars(){
    echo "ups_state=$(state)"
    for kv in charge:battery.charge runtime:battery.runtime load:ups.load input_voltage:input.voltage; do
        v=$(get "${kv#*:}"); v=${v%%.*}; case $v in ""|*[!0-9]*) v=-1;; esac; echo "ups_${kv%%:*}=$v"
    done
    echo "ups_replace_battery=$(flag RB && echo 1 || echo 0)"
    echo "ups_on_battery=$(flag OB && echo 1 || echo 0)"
    echo "ups_last=$(cat "$U/last_read" 2>/dev/null || echo 0)"
}

status(){
    [ -s "$U/current" ] || { echo "No UPS found (QTS: Control Panel > Hardware > Power > UPS)"; return 0; }
    echo "UPS           $(model)$( s=$(get ups.serial); [ -n "$s" ] && echo ", serial $s")"
    echo "Read from     $(get ups.target), $(date -d "@$(cat "$U/last_read" 2>/dev/null || echo 0)" '+%F %T')"
    echo "Status        $(get ups.status)$( a=$(get ups.alarm); [ -n "$a" ] && echo "  ALARM: $a")"
    echo "Battery       $(get battery.charge)% charge, about $(mins) min runtime, $(get battery.voltage) V (nominal $(get battery.voltage.nominal) V), type $(get battery.type)"
    bd=$(get battery.date); md=$(get battery.mfr.date)
    # APC ships battery.date as a fixed default nobody sets; show it only when it is plausible
    [ -n "$md" ] && [ "$(echo "$bd" | tr -d /)" -lt "$(echo "$md" | tr -d /)" ] 2>/dev/null && bd=""
    echo "Battery date  ${bd:+installed $bd, }made ${md:-?}"
    echo "Load          $(get ups.load)% of $(get ups.realpower.nominal) W"
    echo "Input         $(get input.voltage) V (nominal $(get input.voltage.nominal) V, transfers to battery below $(get input.transfer.low) V / above $(get input.transfer.high) V)"
    echo "Self-test     $(get ups.test.result)"
}

case "$1" in
    check) check;;
    status) [ -s "$U/current" ] || check; status;;
    vars) vars;;
    *) echo "Usage: $0 {check|status|vars}"; exit 1;;
esac
