# Shared helpers for all scripts (busybox ash compatible).
QPKG_ROOT=${QPKG_ROOT:-$(/sbin/getcfg Barnacle Install_Path -f /etc/config/qpkg.conf)}
[ -n "$QPKG_ROOT" ] || QPKG_ROOT=$(cd "$(dirname "$0")" && pwd)
R=${BARNACLE_DIR:-/opt/barnacle}   # BARNACLE_DIR is for the tests only
[ -f "$QPKG_ROOT/etc/barnacle.conf" ] && . "$QPKG_ROOT/etc/barnacle.conf"
[ -f "$QPKG_ROOT/etc/notify.conf" ] && . "$QPKG_ROOT/etc/notify.conf"

level_num(){ case $1 in critical) echo 3;; error) echo 2;; warning|warn) echo 1;; info) echo 0;; *) echo -1;; esac; }

default_level(){ # built-in level per category (overridden by ALERT_<CATEGORY>)
    case $1 in
        canary|ransomware) echo critical;;
        virus|process|service-error) echo error;;
        advisory-kev|advisory-critical|exposure|disk-failing|raid|ups-power|backup|power|fan) echo error;;
        disk-warning|yara|ups-battery|backup-warning|power-warning|sys-temp) echo warning;;
        disk-ok|disk-test|raid-rebuild|ups-ok|backup-ok|power-ok|fan-ok|sys-temp-ok) echo info;;
        engine-outdated) echo warning;;
        engine-update|update-review|integrity-pending) echo info;;
        integrity|update-failed|scan-error|health|posture|login-failures|update-available|advisory) echo warning;;
        *) echo info;;
    esac
}

# alert <category> <message>
# Writes to the QTS event log (QTS has 3 levels: critical is logged as error), to
# log/barnacle.log, optional remote syslog, and the notification channels (notify.sh).
# Every message is tagged "[Barnacle:<category>]".
alert(){
    _ac=$1; shift
    # categories are fixed names; anything else (e.g. from "barnacle.sh event") is rejected
    case $_ac in ''|*[!a-z0-9-]*) _ac=invalid;; esac
    # one line, no control characters: messages often contain file names from the shares,
    # which may hold newlines or escape codes that would forge log lines or break JSON
    # (BusyBox tr ignores octal ranges, so control characters are removed with sed [[:cntrl:]])
    _am=$(printf '%s' "$*" | tr '\n\r\t' '   ' | sed 's/[[:cntrl:]]/ /g' | cut -c1-2000)
    _av=ALERT_$(echo "$_ac" | tr 'a-z-' 'A-Z_')
    eval "_al=\${$_av:-}"
    [ -n "$_al" ] || _al=$(default_level "$_ac")
    case $_al in critical|error) _at=2;; warning|warn) _at=1;; off|none) _at="";; *) _at=0;; esac
    [ -n "$_at" ] || { echo "$(date '+%F %T') [$_ac/off] $_am" >> "$QPKG_ROOT/log/barnacle.log"; return 0; }
    /sbin/log_tool -t "$_at" -a "[Barnacle:$_ac] $_am" -N Barnacle >/dev/null 2>&1
    echo "$(date '+%F %T') [$_ac/$_al] $_am" >> "$QPKG_ROOT/log/barnacle.log"
    syslog_send "$_al" "$_ac" "$_am"
    [ -x "$R/notify.sh" ] && ( "$R/notify.sh" send "$_al" "$_ac" "$_am" >/dev/null 2>&1 & )
    return 0
}

syslog_send(){ # RFC 3164 over UDP via bash /dev/udp (busybox logger cannot log remotely)
    [ -n "${SYSLOG_HOST:-}" ] || return 0
    case $1 in critical) _sys=2;; error) _sys=3;; warning) _sys=4;; *) _sys=6;; esac
    _sypri=$(( ${SYSLOG_FACILITY:-16} * 8 + _sys ))
    _syline="<$_sypri>$(date '+%b %e %H:%M:%S') $(hostname) barnacle: [Barnacle:$2] $3"
    /bin/bash -c 'printf "%s" "$1" > /dev/udp/$2/$3' _ "$_syline" "$SYSLOG_HOST" "${SYSLOG_PORT:-514}" 2>/dev/null
}

pid_alive(){ _pv=$(cat "$1" 2>/dev/null) && [ -n "$_pv" ] && kill -0 "$_pv" 2>/dev/null; }

json_escape(){ # stdin -> JSON string body (newlines kept as \n, other control characters dropped)
    tr '\r' ' ' | sed -e 's/[[:cntrl:]]//g' -e 's/\\/\\\\/g' -e 's/"/\\"/g' -e 's/\t/\\t/g' | awk 'BEGIN{ORS=""} NR>1{print "\\n"} {print}'
}

# curl_cfg: print curl config lines (read with "curl -K -") so secrets such as tokens,
# passwords and secret URLs never appear on the command line (visible in /proc/*/cmdline).
#   curl_cfg url "$URL" header "Authorization: Bearer $T" user "$U:$P"
curl_cfg(){
    while [ $# -ge 2 ]; do
        printf '%s = "%s"\n' "$1" "$(printf '%s' "$2" | tr -d '\n\r' | sed 's/\\/\\\\/g; s/"/\\"/g')"
        shift 2
    done
}

now(){ date +%s; }

# heartbeat <job> start|ok|fail [message]  -> HEARTBEAT_URL_<JOB> (healthchecks.io, Uptime Kuma, plain)
heartbeat(){
    case $1 in ''|*[!a-z0-9-]*) return 0;; esac
    _hevar=HEARTBEAT_URL_$(echo "$1" | tr 'a-z-' 'A-Z_'); eval "_heu=\${$_hevar:-}"
    [ -n "$_heu" ] || return 0
    # message goes into a URL query: keep only safe characters (file names can contain anything)
    _hem=$(printf '%s' "${3:-$2}" | tr -c 'A-Za-z0-9._-' ' ' | tr -s ' ' | sed 's/ /%20/g' | cut -c1-200)
    case ${HEARTBEAT_STYLE:-healthchecks} in
        healthchecks) case $2 in start) _heu="$_heu/start";; fail) _heu="$_heu/fail";; esac;;
        uptimekuma) case $2 in start) return 0;; fail) _heu="$_heu?status=down&msg=$_hem";; *) _heu="$_heu?status=up&msg=$_hem";; esac;;
        plain) [ "$2" = ok ] || return 0;;
    esac
    curl_cfg url "$_heu" | $R/bin/curl -K - -g -fsS -m 15 --retry 2 -o /dev/null 2>/dev/null
}

# vt_lookup <file>: VirusTotal hash lookup (only when VT_API_KEY is set). Prints a short verdict.
vt_lookup(){
    # only regular files, never through a symlink (the path may come from a scan report)
    [ -n "${VT_API_KEY:-}" ] && [ -f "$1" ] && [ ! -L "$1" ] || return 0
    h=$(sha256sum "$1" | cut -d' ' -f1)
    r=$(curl_cfg header "x-apikey: $VT_API_KEY" | $R/bin/curl -K - -sS -m 20 "https://www.virustotal.com/api/v3/files/$h" 2>/dev/null)
    mal=$(echo "$r" | grep -o '"malicious": *[0-9]*' | head -1 | grep -o '[0-9]*$' | cut -c1-6)
    tot=$(echo "$r" | grep -oE '"(harmless|malicious|suspicious|undetected)": *[0-9]+' | head -4 | grep -oE '[0-9]+$' | awk '{s+=$1} END{print s+0}')
    if [ -n "$mal" ]; then echo "VirusTotal: $mal/$tot engines flag sha256 $h"
    else echo "VirusTotal: hash $h not known"; fi
}

# svg_chart <file> <days> <value column> <title>: line chart, one line per series (column 2) of
# "epoch|series|..." rows. Used for disk temperatures and counters, system temperatures and fans.
svg_chart(){
    days=${2:-7}; case $days in 1|7|30|90) ;; *) days=7;; esac
    c=$3
    awk -F'|' -v from="$(( $(now) - days*86400 ))" -v to="$(now)" -v c="$c" -v title="$4" -v days=$days '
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
    }' "$1" 2>/dev/null
}
