#!/bin/sh
# Disk health: SMART values, self-tests and RAID state, with alerts when something gets worse.
#   diskhealth.sh check        read every disk and /proc/mdstat, alert on changes (DISK_SCHEDULE, hourly)
#   diskhealth.sh test short   start a short self-test on every disk (DISK_SHORT_TEST, weekly)
#   diskhealth.sh test long    start a long self-test on the one disk whose last long test is oldest,
#                              if older than DISK_LONG_DAYS (DISK_LONG_TEST, nightly: spreads the load)
#   diskhealth.sh status       table of the disks and arrays
#
# Disks in standby are not woken up (smartctl -n standby); they are read on a later run.
# What raises an alert (each only when the value changes, so nothing repeats every hour):
#   error    SMART overall health FAILED; pending or offline-uncorrectable sectors grow;
#            a self-test fails; a RAID array becomes degraded or a member fails
#   warning  reallocated sectors or reported-uncorrectable errors grow; interface CRC errors grow
#            (often a cable or backplane); temperature above DISK_TEMP_MAX; a known disk disappears
#   info     RAID rebuild started / finished, disk back to normal
R=${BARNACLE_DIR:-/opt/barnacle}   # BARNACLE_DIR is for the tests only
. $R/lib.sh
D=$QPKG_ROOT/run/disks; mkdir -p "$D"; chmod 700 "$D"
SMART="$R/bin/smartctl"
DB=""; [ -f "$R/share/smartmontools/drivedb.h" ] && DB="-B +$R/share/smartmontools/drivedb.h"

# internal disks: /dev/sdX not on USB (that is the boot flash or a backup drive) and NVMe
disks(){
    for b in /sys/block/sd* /sys/block/nvme*n1; do
        [ -e "$b" ] || continue
        n=${b##*/}
        readlink -f "$b/device" 2>/dev/null | grep -q '/usb' && continue
        [ "$(cat "$b/size" 2>/dev/null || echo 0)" -gt 2097152 ] || continue     # > 1 GB
        echo "$n"
    done
}

# smartctl device type: SATA disks behind QNAP's controllers only answer through SAT passthrough
dtype(){
    case $1 in nvme*) echo nvme; return;; esac
    t=$(cat "$D/$1.type" 2>/dev/null)
    [ -n "$t" ] && { echo "$t"; return; }
    for t in sat auto; do
        o=$($SMART $DB -d $t -n standby -i "/dev/$1" 2>/dev/null)
        echo "$o" | grep -q 'SMART support is: *Available' && { echo $t > "$D/$1.type"; echo $t; return; }
        echo "$o" | grep -qi 'standby' && { echo standby; return; }     # ask again when it is awake
    done
    echo none      # not cached: a disk that was not ready yet is probed again next time
}

# one key=value per line for a disk (values limited to safe characters)
read_disk(){
    t=$(dtype "$1"); [ "$t" = none ] && { echo "smart=none"; return 0; }
    [ "$t" = standby ] && { echo "standby=1"; return 0; }
    out=$($SMART $DB -d "$t" -n standby -i -H -c -A -l selftest -l error "/dev/$1" 2>/dev/null); rc=$?
    [ $(( rc & 2 )) -ne 0 ] && echo "$out" | grep -qi 'standby' && { echo "standby=1"; return 0; }
    echo "$out" | awk '
        function v(x){ gsub(/[^A-Za-z0-9 ._:+()\/-]/,"",x); sub(/^ +/,"",x); sub(/ +$/,"",x); return x }
        /^(Device Model|Model Number|Product):/   { s=$0; sub(/^[^:]*: */,"",s); print "model=" v(s) }
        /^Serial [Nn]umber:/                       { s=$0; sub(/^[^:]*: */,"",s); print "serial=" v(s) }
        /^User Capacity:|^Total NVM Capacity:/     { s=$0; sub(/.*\[/,"",s); sub(/\].*/,"",s); print "capacity=" v(s) }
        /^Rotation Rate:/                          { s=$0; sub(/^[^:]*: */,"",s); print "rotation=" v(s) }
        /overall-health self-assessment test result:|SMART Health Status:/ { s=$NF; print "health=" v(s) }
        # ATA attributes: ID NAME FLAG VALUE WORST THRESH TYPE UPDATED WHEN_FAILED RAW
        $1 ~ /^[0-9]+$/ && NF >= 10 && $3 ~ /^0x/ {
            id=$1+0; raw=$10; sub(/[^0-9].*/,"",raw); if (raw=="") raw=0
            if ($9 == "FAILING_NOW") print "attr_failing=" v($2)
            if (id==5)   print "realloc=" raw
            if (id==9)   print "hours=" raw
            if (id==187) print "uncorrect=" raw
            if (id==197) print "pending=" raw
            if (id==198) print "offline=" raw
            if (id==199) print "crc=" raw
            if (id==194) t194=raw; if (id==190) t190=raw }
        # NVMe
        /^Temperature:/                 { s=$2; print "temp=" s+0 }
        /^Power On Hours:/              { s=$4; gsub(/,/,"",s); print "hours=" s+0 }
        /^Media and Data Integrity Errors:/ { s=$NF; gsub(/,/,"",s); print "uncorrect=" s+0 }
        /^Percentage Used:/             { s=$3; print "wear=" s+0 }
        /^Available Spare:/             { s=$3; print "spare=" s+0 }
        /^Critical Warning:/            { print "critical=" (($3=="0x00") ? 0 : 1) }
        # newest self-test (first line of the log): "# 1  Short offline  Completed without error  00%  43430  -"
        /^# *1 / && !st { st=1; s=$0; sub(/^# *1 +/,"",s)
            n=split(s,w,/  +/); print "test_type=" v(w[1]); print "test_result=" v(w[2]); print "test_key=" v(s) }
        /^ATA Error Count:/             { print "errors=" $4+0 }
        /^No Errors Logged/             { print "errors=0" }
        END { if (t194 != "") print "temp=" t194; else if (t190 != "") print "temp=" t190 }
    '
    echo "$out" | grep -qi 'self-test routine in progress\|test in progress' && echo "test_running=1"
    return 0
}

get(){ sed -n "s/^$1=//p" "$2" 2>/dev/null | head -1; }

# compare the new reading with the last one and alert on changes
compare(){ # dev new-file
    dev=$1; nf=$2
    ser=$(get serial "$nf"); [ -n "$ser" ] || return 0
    case $ser in *[!A-Za-z0-9._-]*) ser=$(echo "$ser" | tr -cd 'A-Za-z0-9._-');; esac
    old=$D/disk-$ser.last
    tail4=$ser; [ ${#ser} -gt 4 ] && tail4=${ser#${ser%????}}
    b=$(bay "$dev"); id="$dev${b:+ in $b} ($(get model "$nf"), serial ending $tail4)"
    # an incomplete reading (no attribute table / power-on hours) must not replace the baseline
    grep -q '^hours=' "$nf" || return 0
    max=${DISK_TEMP_MAX:-50}; case $dev in nvme*) max=${DISK_TEMP_MAX_NVME:-70};; esac
    if [ ! -f "$old" ]; then      # first reading: baseline, only the temperature is checked
        tn=$(get temp "$nf"); [ -n "$tn" ] && [ "$tn" -gt "$max" ] && { alert disk-warning "disk $id: temperature ${tn} C (limit $max C). Check fans and airflow."; echo "temp_alerted=1" >> "$nf"; }
        cp "$nf" "$old"; return 0
    fi
    grow(){ a=$(get "$1" "$old"); b=$(get "$1" "$nf"); [ -n "$b" ] && [ "${b:-0}" -gt "${a:-0}" ] && echo "$a -> $b"; }
    h=$(get health "$nf")
    [ "$h" = FAILED ] && [ "$(get health "$old")" != FAILED ] && alert disk-failing "disk $id: SMART overall health FAILED. Back up now and replace the disk."
    [ "$(get critical "$nf")" = 1 ] && [ "$(get critical "$old")" != 1 ] && alert disk-failing "disk $id: NVMe critical warning set. Back up now and replace the disk."
    g=$(grow pending);   [ -n "$g" ] && alert disk-failing "disk $id: pending (unreadable) sectors $g. Data on them may be lost; back up and plan a replacement."
    g=$(grow offline);   [ -n "$g" ] && alert disk-failing "disk $id: offline uncorrectable sectors $g. Back up and plan a replacement."
    g=$(grow realloc);   [ -n "$g" ] && alert disk-warning "disk $id: reallocated sectors $g. A few can be normal; a rising count means the disk is wearing out."
    g=$(grow uncorrect); [ -n "$g" ] && alert disk-warning "disk $id: uncorrectable errors $g."
    g=$(grow crc);       [ -n "$g" ] && alert disk-warning "disk $id: interface CRC errors $g. Usually a loose disk, bad tray contact or backplane, not the disk itself."
    g=$(grow errors);    [ -n "$g" ] && alert disk-warning "disk $id: SMART error log entries $g."
    af=$(get attr_failing "$nf"); [ -n "$af" ] && [ "$af" != "$(get attr_failing "$old")" ] && alert disk-failing "disk $id: SMART attribute $af is below its failure threshold."
    # self-test: a new finished entry at the top of the log (running tests are waited for)
    tk=$(get test_key "$nf"); tr=$(get test_result "$nf"); tt=$(get test_type "$nf")
    case $tr in *[Pp]rogress*) sed -i '/^test_key=/d' "$nf"; grep '^test_key=' "$old" >> "$nf";;   # keep the old key until it finishes
    *)  if [ -n "$tk" ] && [ "$tk" != "$(get test_key "$old")" ]; then
            case $tr in
                "Completed without error") alert disk-ok "disk $id: $tt self-test passed";;
                "Aborted by host"|Interrupted*) alert disk-ok "disk $id: $tt self-test was interrupted: $tr"
                    case $tt in Extended*) rm -f "$D/long-$ser";; esac;;     # try the long test again soon
                *) alert disk-failing "disk $id: $tt self-test failed: $tr. Back up and plan a replacement.";;
            esac
        fi;;
    esac
    # temperature, with 3 degrees of hysteresis
    tn=$(get temp "$nf"); to=$(get temp_alerted "$old")
    if [ -n "$tn" ] && [ "$tn" -gt "$max" ] && [ -z "$to" ]; then alert disk-warning "disk $id: temperature ${tn} C (limit $max C). Check fans and airflow."; echo "temp_alerted=1" >> "$nf"
    elif [ -n "$to" ] && [ -n "$tn" ] && [ "$tn" -ge $((max - 3)) ]; then echo "temp_alerted=1" >> "$nf"; fi
    cp "$nf" "$old"
}

raid(){
    # one line per data array: name|level|n|m|status|action   (QTS system arrays md9/md13/md256/md322 skipped)
    awk '
        /^md[0-9]+ :/ { if (name!="") print name "|" lvl "|" n "|" m "|" st "|" act "|" fail
                        name=$1; lvl="?"; n=""; m=""; st=""; act="-"; fail=0; inact=($3=="inactive")
                        for (i=3;i<=NF;i++) { if (lvl=="?" && $i ~ /^(raid|linear|multipath)/) lvl=$i; if ($i ~ /\(F\)$/) fail++ } }
        name!="" && /blocks/ { for (i=1;i<NF;i++) if ($i ~ /^\[[0-9]+\/[0-9]+\]$/) {
            x=$i; gsub(/[][]/,"",x); split(x,a,"/"); n=a[1]; m=a[2]; st=$(i+1); gsub(/[][]/,"",st) } }
        name!="" && /(recovery|resync|reshape|check) *=/ { match($0,/(recovery|resync|reshape|check) *= *[0-9.]+%/); act=substr($0,RSTART,RLENGTH); gsub(/ /,"",act) }
        END { if (name!="") print name "|" lvl "|" n "|" m "|" st "|" act "|" fail }
    ' /proc/mdstat 2>/dev/null | awk -F'|' -v OFS='|' '{ if ($3=="" || $4=="") { if ($2 ~ /^(raid0|linear)$/) { $3=1; $4=1; $5="no redundancy" } else { $3=1; $4=0; $5="inactive" } } print }' | awk -F'|' '$1 !~ /^md(9|13|256|322)$/ && $3 < 32'
}

check(){
    heartbeat disks start
    : > "$D/current.new"
    for dev in $(disks); do
        nf=$D/$dev.reading; read_disk "$dev" > "$nf.tmp"
        if grep -q '^standby=1' "$nf.tmp"; then rm -f "$nf.tmp"; echo "$dev|$(get serial "$nf" | tr -cd 'A-Za-z0-9._-')|standby" >> "$D/current.new"; continue; fi
        if grep -q '^smart=none' "$nf.tmp"; then rm -f "$nf.tmp"; echo "$dev||nosmart" >> "$D/current.new"; continue; fi
        mv "$nf.tmp" "$nf"
        echo "$dev|$(get serial "$nf" | tr -cd 'A-Za-z0-9._-')|read" >> "$D/current.new"
        # history for the graphs: epoch|disk|serial|temp|realloc|pending|offline|crc
        grep -q '^hours=' "$nf" && echo "$(now)|$dev|$(get serial "$nf" | tr -cd 'A-Za-z0-9._-')|$(get temp "$nf")|$(get realloc "$nf")|$(get pending "$nf")|$(get offline "$nf")|$(get crc "$nf")" >> "$D/history"
        compare "$dev" "$nf"
    done
    # a known disk that is gone (only for serials read before; standby disks are not "gone")
    if [ -f "$D/current" ]; then
        awk -F'|' '$2 != "" && $2 != "standby" && $2 != "nosmart" {print $2}' "$D/current" | while IFS= read -r s; do
            awk -F'|' -v s="$s" '$2 == s {f=1} END{exit !f}' "$D/current.new" \
                || alert disk-warning "disk with serial ending $( [ ${#s} -gt 4 ] && echo "${s#${s%????}}" || echo "$s") is no longer seen (removed, failed, or the controller dropped it)"
        done
    fi
    mv "$D/current.new" "$D/current"
    # keep 90 days of history (pruned once a day)
    if [ ! -f "$D/history.pruned" ] || [ $(( $(now) - $(stat -c %Y "$D/history.pruned") )) -gt 86400 ]; then
        awk -F'|' -v c=$(( $(now) - 90*86400 )) '$1 >= c' "$D/history" > "$D/history.new" 2>/dev/null && mv "$D/history.new" "$D/history"
        touch "$D/history.pruned"
    fi
    # RAID
    raid > "$D/raid.new"
    while IFS='|' read -r name lvl n m st act fail; do
        o=$(grep "^$name|" "$D/raid" 2>/dev/null)
        om=$(echo "$o" | cut -d'|' -f4); oact=$(echo "$o" | cut -d'|' -f6); ofail=$(echo "$o" | cut -d'|' -f7)
        if [ "$m" -lt "$n" ] && { [ -z "$o" ] || [ "${om:-$n}" -ge "$n" ] || [ "$m" -lt "${om:-$n}" ]; }; then
            alert raid "RAID $name ($lvl) is degraded: $m of $n disks active [$st]. Another disk failure can lose the volume; replace the failed disk."
        fi
        [ "${fail:-0}" -gt "${ofail:-0}" ] && alert raid "RAID $name ($lvl): a member disk is marked failed."
        if [ "$act" != "-" ] && [ "${oact:--}" = "-" ]; then alert raid-rebuild "RAID $name ($lvl): ${act%%=*} started (${act#*=})$( [ "${act%%=*}" = check ] && echo "; this is QTS's periodic consistency check")."
        elif [ "$act" = "-" ] && [ -n "$oact" ] && [ "$oact" != "-" ]; then alert raid-rebuild "RAID $name ($lvl): ${oact%%=*} finished, $m of $n disks active."; fi
    done < "$D/raid.new"
    mv "$D/raid.new" "$D/raid"
    now > "$D/last"
    heartbeat disks ok
}

test_start(){
    case $1 in
        short)
            ok=""; skip=""
            for dev in $(disks); do t=$(dtype "$dev"); case $t in none|standby) continue;; esac
                # never abort a running (long) test
                if $SMART $DB -d "$t" -c "/dev/$dev" 2>/dev/null | grep -qi 'self-test routine in progress'; then skip="$skip $dev"; continue; fi
                $SMART $DB -d "$t" -t short "/dev/$dev" >/dev/null 2>&1 && ok="$ok $dev"
            done
            [ -n "$ok" ] && alert disk-test "short SMART self-test started on$ok${skip:+ (still testing:$skip)}; results are read by the next check"
            [ -n "$ok" ];;
        long)
            days=${DISK_LONG_DAYS:-30}
            # not while any disk is testing or a RAID rebuild runs
            for dev in $(disks); do t=$(dtype "$dev"); case $t in none|standby) continue;; esac
                $SMART $DB -d "$t" -c "/dev/$dev" 2>/dev/null | grep -qi 'self-test routine in progress' && return 0; done
            awk -F'|' '$6 != "-"' "$D/raid" 2>/dev/null | grep -q . && return 0
            best=""; bestt=9999999999
            for dev in $(disks); do
                t=$(dtype "$dev"); case $t in none|standby) continue;; esac
                s=$(get serial "$D/$dev.reading" | tr -cd 'A-Za-z0-9._-'); [ -n "$s" ] || continue
                lt=$(cat "$D/long-$s" 2>/dev/null || echo 0)
                [ "$lt" -lt "$bestt" ] && { best=$dev; bestt=$lt; bests=$s; }
            done
            [ -n "$best" ] || return 0
            [ $(( $(now) - bestt )) -ge $(( days * 86400 )) ] || return 0
            # stamped at the start; an aborted or interrupted long test removes the stamp (compare)
            $SMART $DB -d "$(dtype "$best")" -t long "/dev/$best" >/dev/null 2>&1 || return 1
            now > "$D/long-$bests"
            alert disk-test "long SMART self-test started on $best (takes hours on large disks; the NAS may be slower meanwhile)";;
        *) echo "Usage: $0 test {short|long}"; return 1;;
    esac
}

status(){
    printf '%-6s %-7s %-24s %-9s %5s %7s %8s %8s %8s %4s  %s\n' disk bay model health temp hours realloc pending offline crc "last self-test"
    while IFS='|' read -r dev ser s; do
        f=$D/$dev.reading
        case $s in standby) printf '%-6s %s\n' "$dev" "(in standby, read later)"; continue;; nosmart) printf '%-6s %s\n' "$dev" "(no SMART)"; continue;; esac
        printf '%-6s %-7s %-24s %-9s %5s %7s %8s %8s %8s %4s  %s\n' "$dev" "$(bay "$dev" | sed 's/^bay //')" "$(get model "$f" | cut -c1-24)" "$(get health "$f")" "$(get temp "$f")" \
            "$(get hours "$f")" "$(get realloc "$f")" "$(get pending "$f")" "$(get offline "$f")" "$(get crc "$f")" "$(get test_type "$f") $(get test_result "$f")"
    done < "$D/current" 2>/dev/null
    echo
    awk -F'|' '{printf "%-6s %-7s %s/%s active [%s]%s\n", $1, $2, $4, $3, $5, ($6 != "-" ? "  " $6 : "")}' "$D/raid" 2>/dev/null
}

# disk|model|health|temp|hours|realloc|pending|offline|crc|test|state   (state: ok, warning, failing)
summary(){
    while IFS='|' read -r dev ser s; do
        f=$D/$dev.reading
        case $s in standby|nosmart) echo "$dev|||||||||$s|$s"; continue;; esac
        h=$(get health "$f"); tr=$(get test_result "$f")
        st=ok
        [ "$(get realloc "$f")" -gt 0 ] 2>/dev/null && st=warning
        [ "$(get crc "$f")" -gt 0 ] 2>/dev/null && st=warning
        [ "$(get uncorrect "$f")" -gt 0 ] 2>/dev/null && st=warning
        [ "$(get temp_alerted "$f")" = 1 ] && st=warning
        [ "$h" = FAILED ] && st=failing
        [ "$(get critical "$f")" = 1 ] && st=failing
        [ -n "$(get attr_failing "$f")" ] && st=failing
        [ "$(get pending "$f")" -gt 0 ] 2>/dev/null && st=failing
        [ "$(get offline "$f")" -gt 0 ] 2>/dev/null && st=failing
        case $tr in ""|"Completed without error"|"Aborted by host"|Interrupted*|*progress*) ;; *) st=failing;; esac
        echo "$dev|$(get model "$f")|$h|$(get temp "$f")|$(get hours "$f")|$(get realloc "$f")|$(get pending "$f")|$(get offline "$f")|$(get crc "$f")|$(get test_type "$f") $tr|$st"
    done < "$D/current" 2>/dev/null
}

# SVG line chart of one history column for every disk over the last N days
#   svg <days> <column: temp|realloc|pending|offline|crc> <title>
svg(){
    days=${1:-7}; case $days in 1|7|30|90) ;; *) days=7;; esac
    case $2 in temp) c=4;; realloc) c=5;; pending) c=6;; offline) c=7;; crc) c=8;; *) return 1;; esac
    awk -F'|' -v from="$(( $(now) - days*86400 ))" -v to="$(now)" -v c="$c" -v title="$3" -v days=$days '
    BEGIN { W=640; H=220; L=40; Rm=10; T=26; B=30
            split("#e8590c #1c7ed6 #2f9e44 #ae3ec9 #f59f00 #0ca678 #d6336c #5c7cfa #868e96 #fab005", col, " ") }
    $1 >= from && $c ~ /^[0-9]+$/ {
        d=$2; if (!(d in idx)) { idx[d]=++nd; name[nd]=d }
        k=idx[d]; n[k]++; x[k,n[k]]=$1; y[k,n[k]]=$c
        if (!seen || $c < lo) lo=$c; if (!seen || $c > hi) hi=$c; seen=1 }
    END {
        printf "<svg viewBox=\"0 0 %d %d\" width=\"100%%\" role=\"img\" aria-label=\"%s\" style=\"max-width:%dpx;font:11px sans-serif\">", W, H, title, W
        printf "<text x=\"%d\" y=\"16\" fill=\"currentColor\" font-weight=\"bold\">%s</text>", L, title
        if (!seen) { printf "<text x=\"%d\" y=\"%d\" fill=\"currentColor\" opacity=\".6\">no readings yet</text></svg>", L, H/2; exit }
        if (hi == lo) { hi=lo+1; if (lo > 0) lo=lo-1 }
        pad=(hi-lo)*0.1; lo2=lo-pad; if (lo >= 0 && lo2 < 0) lo2=0; hi2=hi+pad
        pw=W-L-Rm; ph=H-T-B
        # horizontal grid: 4 steps
        for (i=0;i<=4;i++) { v=lo2+(hi2-lo2)*i/4; yy=T+ph-(v-lo2)/(hi2-lo2)*ph
            printf "<line x1=\"%d\" x2=\"%d\" y1=\"%.1f\" y2=\"%.1f\" stroke=\"currentColor\" opacity=\".15\"/>", L, W-Rm, yy, yy
            printf "<text x=\"%d\" y=\"%.1f\" text-anchor=\"end\" fill=\"currentColor\" opacity=\".7\">%s</text>", L-4, yy+4, (hi2-lo2 < 8 ? sprintf("%.1f",v) : sprintf("%d",v+0.5)) }
        # time axis: day labels
        step=(days<=1)?6*3600:(days<=7?86400:(days<=30?7*86400:30*86400))
        for (tt=to; tt>=from; tt-=step) { xx=L+(tt-from)/(to-from)*pw
            printf "<line x1=\"%.1f\" x2=\"%.1f\" y1=\"%d\" y2=\"%d\" stroke=\"currentColor\" opacity=\".1\"/>", xx, xx, T, T+ph
            lab=(tt==to)?"now":sprintf("-%d%s", (to-tt)/(step<86400?3600:86400), (step<86400?"h":"d"))
            printf "<text x=\"%.1f\" y=\"%d\" text-anchor=\"middle\" fill=\"currentColor\" opacity=\".7\">%s</text>", xx, H-B+14, lab }
        for (k=1;k<=nd;k++) { pts=""
            for (j=1;j<=n[k];j++) pts=pts sprintf("%.1f,%.1f ", L+(x[k,j]-from)/(to-from)*pw, T+ph-(y[k,j]-lo2)/(hi2-lo2)*ph)
            printf "<polyline fill=\"none\" stroke=\"%s\" stroke-width=\"1.6\" points=\"%s\"><title>%s</title></polyline>", col[(k-1)%10+1], pts, name[k]
            printf "<text x=\"%d\" y=\"%d\" fill=\"%s\">%s %s</text>", L+(k-1)*70, H-4, col[(k-1)%10+1], "\342\226\240", name[k] }
        printf "</svg>"
    }' "$D/history" 2>/dev/null
}

# physical bay of a disk: QTS records it in /etc/enclosure_*.conf (port_id of the PhysicalDisk
# whose pd_sys_name is /dev/sdX). Enclosure 0 is the NAS itself; others are expansion units.
bays(){ for f in ${BARNACLE_ETC:-/etc}/enclosure_*.conf; do [ -f "$f" ] || continue; e=${f##*enclosure_}; e=${e%.conf}
    awk -v e="$e" -F' = ' '/^\[PhysicalDisk/{p=""} $1=="port_id"{p=$2} $1=="pd_sys_name" && p!=""{d=$2; sub(/.*\//,"",d); print d "|" (e==0 ? "bay " p : "expansion " e " bay " p)}' "$f"
done 2>/dev/null; }
bay(){ bays | awk -F'|' -v d="$1" '$1==d{print $2; exit}'; }

case "$1" in
    svg) shift; svg "$@";;
    summary) summary;;
    bays) bays;;
    check) check;;
    test) test_start "$2";;
    status) [ -f "$D/current" ] || check >/dev/null; status;;
    *) echo "Usage: $0 {check|test short|test long|status}"; exit 1;;
esac
