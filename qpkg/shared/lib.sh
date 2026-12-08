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
        advisory-kev|advisory-critical|exposure|disk-failing|raid|ups-power|backup|power) echo error;;
        disk-warning|yara|ups-battery|backup-warning|power-warning) echo warning;;
        disk-ok|disk-test|raid-rebuild|ups-ok|backup-ok|power-ok) echo info;;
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
