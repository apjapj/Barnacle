#!/bin/sh
# YARA scanning with the full rule set. ClamAV loads only the YARA rules its own parser
# understands (on QTS 4.3.6 about 1,500 of YARA Forge's rules are skipped); the bundled YARA
# 4.5 runs all of them, plus your own rules in etc/yara/*.yar.
#   yarascan.sh compile        compile the rules (after every signature update)
#   yarascan.sh check          new and changed files since the last run, plus /tmp, /dev/shm,
#                              /var/tmp and changed app files (YARA_SCHEDULE, every 6 hours)
#   yarascan.sh full [paths]   every file in YARA_PATHS (default: the weekly and monthly scan
#                              paths); runs after the weekly scan when YARA_WITH_SCAN=yes
#   yarascan.sh hits           matches of the last 90 days
# Matches are reported (category yara, warning), never moved: YARA rules describe what a file
# looks like, and some match legitimate tools. Silence a rule with YARA_IGNORE_RULES="name ...".
R=${BARNACLE_DIR:-/opt/barnacle}   # BARNACLE_DIR is for the tests only
. $R/lib.sh
Y=$QPKG_ROOT/run/yara; mkdir -p "$Y"; chmod 700 "$Y"
RULES=$Y/rules.yarc
HITS=$Y/hits                       # date|rule|path
SEEN=$Y/seen                       # rule|path|mtime already reported
MAXKB=$(( ${YARA_MAX_MB:-64} * 1024 ))

sources(){ ls "$QPKG_ROOT"/db/*.yar "$QPKG_ROOT"/etc/yara/*.yar "$QPKG_ROOT"/etc/yara/*.yara 2>/dev/null; }

compile(){
    src=$(sources); [ -n "$src" ] || { echo "no YARA rules yet"; return 1; }
    if [ -f "$RULES" ]; then
        newer=""; for f in $src; do [ -n "$(find "$f" -newer "$RULES" 2>/dev/null)" ] && newer=1; done
        [ -n "$newer" ] || return 0
    fi
    # shellcheck disable=SC2086
    if $R/bin/yarac -w $src "$RULES.new" > "$Y/compile.log" 2>&1; then
        mv "$RULES.new" "$RULES"
        grep -hcE '^(private |global )*rule ' $src | awk '{s+=$1} END{print s+0}' > "$Y/count"
        return 0
    fi
    rm -f "$RULES.new"
    alert update-failed "YARA rules did not compile, the previous set stays in use: $(grep -m1 -i error "$Y/compile.log" | cut -c1-200)"
    return 1
}

# file list on stdin (one path per line) -> scan, record and alert
scan_list(){ # label
    cat > "$Y/list.$$"
    nfiles=$(wc -l < "$Y/list.$$")
    [ "$nfiles" -gt 0 ] || { rm -f "$Y/list.$$"; echo 0; return 0; }
    $R/bin/yara -C -w -f -p "${YARA_THREADS:-2}" -a 60 --scan-list "$RULES" "$Y/list.$$" 2>/dev/null > "$Y/out.$$"
    rm -f "$Y/list.$$"
    d=$(date '+%F %T'); new=0
    # "rule path"; a path may contain spaces but the rule name cannot
    while IFS= read -r l; do
        rule=${l%% *}; path=${l#* }
        case $rule in ''|*[!A-Za-z0-9_]*) continue;; esac
        [ -f "$path" ] || continue
        echo " ${YARA_IGNORE_RULES:-} " | grep -q " $rule " && continue
        key="$rule|$path|$(stat -c %Y "$path" 2>/dev/null)"
        grep -qxF -- "$key" "$SEEN" 2>/dev/null && continue
        echo "$key" >> "$SEEN"
        echo "$d|$rule|$path" | sed 's/[[:cntrl:]]/?/g' >> "$HITS"
        new=$((new+1))
        [ $new -le 10 ] && alert yara "YARA rule $rule matches $path ($1). Check the file; YARA rules can also match legitimate tools."
    done < "$Y/out.$$"
    [ $new -gt 10 ] && alert yara "YARA: $((new - 10)) more match(es) in this $1 run, see the status page"
    rm -f "$Y/out.$$"
    echo "$nfiles"
}

# never scan Barnacle itself (its rule files match their own strings) or snapshot/recycle folders
EXCL='/\.qpkg/Barnacle(/|$)|/@Recycle/|/@Recently-Snapshot/|/\.@__thumb/|/\.@__qini|/\.streams/|/@Snapshot/'

# real paths: /share/<name> are symlinks, and find does not descend into a symlinked start folder
realpaths(){ for p in "$@"; do r=$(readlink -f -- "$p" 2>/dev/null) && [ -d "$r" ] && echo "$r"; done | sort -u | tr '\n' ' '; }
paths_default(){ realpaths ${YARA_PATHS:-$SCAN_PATHS $SCAN_MONTHLY_PATHS}; }

check(){
    compile || [ -f "$RULES" ] || return 1
    heartbeat yara start
    m=$Y/last; t=$Y/last.new; touch "$t"
    {
        # always: the places droppers and miners use
        find /tmp /dev/shm /var/tmp -xdev -type f -size -${MAXKB}k 2>/dev/null
        if [ -f "$m" ]; then
            # shellcheck disable=SC2046
            find $(paths_default) $(realpaths /share/CACHEDEV*_DATA/.qpkg) -xdev -type f -newer "$m" -size -${MAXKB}k 2>/dev/null
        fi
    } | grep -vE "$EXCL" | sort -u | scan_list "6-hourly check" > "$Y/files"
    mv "$t" "$m"
    now > "$Y/last_run"
    heartbeat yara ok
    echo "YARA: $(cat "$Y/files") file(s) checked"
}

full(){
    compile || [ -f "$RULES" ] || return 1
    if [ $# -gt 0 ]; then p=$(realpaths "$@"); else p=$(paths_default); fi
    [ -n "$(echo $p)" ] || { echo "no paths"; return 1; }
    # shellcheck disable=SC2086
    n=$(find $p -xdev -type f -size -${MAXKB}k 2>/dev/null | grep -vE "$EXCL" | scan_list "full scan")
    now > "$Y/last_full"
    echo "YARA full scan: $n file(s)"
}

prune(){ [ -f "$HITS" ] && awk -F'|' -v c="$(date -d "@$(( $(now) - 90*86400 ))" '+%F')" 'substr($1,1,10) >= c' "$HITS" > "$HITS.new" && mv "$HITS.new" "$HITS"; return 0; }

case "$1" in
    compile) rm -f "$RULES"; compile && echo "compiled $(cat "$Y/count") rules";;
    check) check; prune;;
    full) shift; full "$@"; prune;;
    hits) [ -s "$HITS" ] && sort -r "$HITS" | awk -F'|' '{printf "%s  %-40s %s\n", $1, $2, $3}' || echo "no YARA matches";;
    *) echo "Usage: $0 {compile|check|full [paths]|hits}"; exit 1;;
esac
