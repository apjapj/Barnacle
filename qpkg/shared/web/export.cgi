#!/bin/sh
# Downloads for the status page (QTS administrator session required):
#   export.cgi?what=advisories&format=csv|txt   QNAP advisories relevant to this NAS
#   export.cgi?what=events&format=csv|txt       Barnacle's event log (last 30 days)
#   export.cgi?what=posture&format=txt|csv      latest QTS settings check-up
#   export.cgi?what=status&format=txt|csv       current status values
#   export.cgi?what=integrity&format=txt|csv    latest integrity check report
#   export.cgi?what=yara&format=txt|csv         YARA matches (90 days)
#   export.cgi?what=disks&format=txt|csv        disk health (SMART) and RAID state
#   export.cgi?what=ups&format=txt|csv          UPS readings
#   export.cgi?what=backup&format=txt|csv       backup jobs and their last runs
#   export.cgi?what=exposure&format=txt|csv     latest internet exposure check
#   export.cgi?what=components&format=txt|csv   versions of QTS's own components
. "$(dirname "$0")/common.sh"
if ! qts_admin "$(cookie NAS_SID)"; then
    printf 'Status: 403 Forbidden\r\nContent-Type: text/plain\r\n'; security_headers; printf '\r\nforbidden\n'; exit 0
fi
what=$(param what "${QUERY_STRING:-}"); fmt=$(param format "${QUERY_STRING:-}")
case $what in advisories|events|posture|status|integrity|exposure|components|disks|yara|ups|backup) ;; *) what=status;; esac
case $fmt in csv|txt) ;; *) fmt=txt;; esac
host=$(hostname | tr -cd 'A-Za-z0-9_-')
name="barnacle-$host-$what-$(date +%Y%m%d-%H%M).$fmt"
ctype="text/plain"; [ $fmt = csv ] && ctype="text/csv"
printf 'Content-Type: %s; charset=utf-8\r\nContent-Disposition: attachment; filename="%s"\r\nCache-Control: no-store\r\n' "$ctype" "$name"
security_headers; printf '\r\n'

# CSV field: quote it, double inner quotes, and neutralise spreadsheet formulas (=, +, -, @)
csvq(){ awk 'BEGIN{ORS=""} {gsub(/"/,"\"\""); if (NR>1) print " "; print} END{}' | sed 's/^\([=+@-]\)/'"'"'\1/; s/^/"/; s/$/"/'; }
row(){ first=1; for f in "$@"; do [ $first = 1 ] || printf ','; first=0; printf '%s' "$f" | csvq; done; printf '\r\n'; }

case $what in
advisories)
    A=$QPKG_ROOT/run/advisories/relevant
    if [ $fmt = csv ]; then
        row published source id severity summary link
        [ -s "$A" ] && sort -r "$A" | while IFS='|' read -r d src id sev sum; do
            case $id in CVE-*) u="https://nvd.nist.gov/vuln/detail/$id";; VU#*) u="https://kb.cert.org/vuls/id/${id#VU#}/";; QSA-*) u="https://www.qnap.com/en/security-advisory/$id";; *) u="";; esac
            row "$d" "$src" "$id" "$sev" "$sum" "$u"
        done
    else
        echo "QNAP security advisories that mention QTS or an installed app on $host ($(date '+%F %T'))"
        echo "Sources: CISA KEV, NVD (QNAP CVEs and CVEs matching QTS's component versions), CERT/CC, QNAP advisory feed. Check each item."
        echo
        $R/advisories.sh list
    fi;;
events)
    L=$QPKG_ROOT/log/barnacle.log
    cut=$(date -d "@$(( $(date +%s) - 30*86400 ))" '+%F %T')
    if [ $fmt = csv ]; then
        row time category level message
        awk -v c="$cut" 'substr($0,1,19) >= c' "$L" 2>/dev/null | while IFS= read -r l; do
            t=$(echo "$l" | cut -c1-19); rest=$(echo "$l" | cut -c21-)
            case $rest in "["*"/"*"] "*) cl=${rest%%]*}; cl=${cl#[}; msg=${rest#*] };; *) cl="/"; msg=$rest;; esac
            row "$t" "${cl%/*}" "${cl#*/}" "$msg"
        done
    else
        echo "Barnacle events on $host, last 30 days ($(date '+%F %T'))"; echo
        awk -v c="$cut" 'substr($0,1,19) >= c' "$L" 2>/dev/null
    fi;;
posture)
    p=$(ls -1t $QPKG_ROOT/log/posture-*.log 2>/dev/null | head -1)
    if [ -z "$p" ]; then echo "The QTS settings check-up has not run yet."
    elif [ $fmt = csv ]; then
        row id finding
        sed -n 's/^- \[\([a-z0-9-]*\)\] \(.*\)$/\1|\2/p' "$p" | while IFS='|' read -r id f; do row "$id" "$f"; done
    else cat "$p"; fi;;
integrity)
    i=$(ls -1t $QPKG_ROOT/log/integrity-*.log 2>/dev/null | head -1)
    if [ -z "$i" ]; then echo "No integrity check has run yet."
    elif [ $fmt = csv ]; then
        row type path
        sed -n '/== State differences/,/== File changes/p' "$i" | grep -E '^[-+]([^-+]|$)' | while IFS= read -r l; do row state "$l"; done
        grep -E '^[fdl][^:]*: /' "$i" | sed 's|^[^:]*: ||' | while IFS= read -r l; do row file "$l"; done
    else cat "$i"; fi;;
yara)
    if [ $fmt = csv ]; then
        row time rule path
        sort -r $QPKG_ROOT/run/yara/hits 2>/dev/null | while IFS='|' read -r a b c; do row "$a" "$b" "$c"; done
    else echo "YARA matches on $host, last 90 days ($(date '+%F %T'))"; echo; $R/yarascan.sh hits; fi;;
backup)
    if [ $fmt = csv ]; then row job_id name schedule period_days enabled source target last_start last_stop last_status last_errors last_success
        while IFS='|' read -r a b c d e f g h i j k l; do row "$a" "$b" "$c" "$d" "$e" "$f" "$g" "$h" "$i" "$j" "$k" "$l"; done < $QPKG_ROOT/run/backup/jobs 2>/dev/null
    else echo "Backups on $host ($(date '+%F %T'))"; echo; $R/backup.sh status; fi;;
ups)
    if [ $fmt = csv ]; then row key value; sed 's/=/|/' $QPKG_ROOT/run/ups/current 2>/dev/null | while IFS='|' read -r a b; do row "$a" "$b"; done
    else echo "UPS on $host ($(date '+%F %T'))"; echo; $R/ups.sh status; fi;;
disks)
    if [ $fmt = csv ]; then
        row disk model health temperature_c power_on_hours reallocated pending offline crc last_self_test state
        $R/diskhealth.sh summary 2>/dev/null | while IFS='|' read -r a b c d e f g h i j k; do row "$a" "$b" "$c" "$d" "$e" "$f" "$g" "$h" "$i" "$j" "$k"; done
    else echo "Disk health on $host ($(date '+%F %T'))"; echo; $R/diskhealth.sh status; fi;;
exposure)
    X=$QPKG_ROOT/run/exposure
    if [ ! -f "$X/report" ]; then echo "The internet exposure check has not run yet."
    elif [ $fmt = csv ]; then
        row id finding
        sed -n 's/^- \[\([a-z0-9-]*\)\] \(.*\)$/\1|\2/p' "$X/report" | while IFS='|' read -r id f; do row "$id" "$f"; done
    else cat "$X/report"; fi;;
components)
    C=$QPKG_ROOT/run/advisories/components
    if [ ! -s "$C" ]; then echo "QTS's components have not been checked yet (advisories check, daily)."
    elif [ $fmt = csv ]; then
        row component version cpe end_of_life
        while IFS='|' read -r a b c d; do row "$a" "$b" "$c" "$( [ "$d" = 1 ] && echo yes || echo no)"; done < "$C"
    else echo "QTS's own components on $host ($(date '+%F %T'))"; echo; $R/advisories.sh components; fi;;
status)
    if [ $fmt = csv ]; then
        row key value
        $R/health.sh vars | while IFS='=' read -r k v; do row "$k" "$v"; done
    else
        echo "Barnacle status on $host ($(date '+%F %T'))"; echo
        $R/health.sh summary; echo
        $R/health.sh vars
    fi;;
esac
