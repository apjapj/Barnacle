# Shared helpers for all scripts (busybox ash compatible).
QPKG_ROOT=${QPKG_ROOT:-$(/sbin/getcfg Barnacle Install_Path -f /etc/config/qpkg.conf)}
[ -n "$QPKG_ROOT" ] || QPKG_ROOT=$(cd "$(dirname "$0")" && pwd)
R=/opt/barnacle
[ -f "$QPKG_ROOT/etc/barnacle.conf" ] && . "$QPKG_ROOT/etc/barnacle.conf"
[ -f "$QPKG_ROOT/etc/notify.conf" ] && . "$QPKG_ROOT/etc/notify.conf"

level_num(){ case $1 in critical) echo 3;; error) echo 2;; warning|warn) echo 1;; info) echo 0;; *) echo -1;; esac; }

default_level(){ # built-in level per category (overridden by ALERT_<CATEGORY>)
    case $1 in
        canary|ransomware) echo critical;;
        virus|process|service-error) echo error;;
        advisory-kev|advisory-critical) echo error;;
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
    cat=$1; shift
    # categories are fixed names; anything else (e.g. from "barnacle.sh event") is rejected
    case $cat in ''|*[!a-z0-9-]*) cat=invalid;; esac
    # one line, no control characters: messages often contain file names from the shares,
    # which may hold newlines or escape codes that would forge log lines or break JSON
    # (BusyBox tr ignores octal ranges, so control characters are removed with sed [[:cntrl:]])
    msg=$(printf '%s' "$*" | tr '\n\r\t' '   ' | sed 's/[[:cntrl:]]/ /g' | cut -c1-2000)
    var=ALERT_$(echo "$cat" | tr 'a-z-' 'A-Z_')
    eval "lvl=\${$var:-}"
    [ -n "$lvl" ] || lvl=$(default_level "$cat")
    case $lvl in critical|error) t=2;; warning|warn) t=1;; off|none) t="";; *) t=0;; esac
    [ -n "$t" ] || { echo "$(date '+%F %T') [$cat/off] $msg" >> "$QPKG_ROOT/log/barnacle.log"; return 0; }
    /sbin/log_tool -t "$t" -a "[Barnacle:$cat] $msg" -N Barnacle >/dev/null 2>&1
    echo "$(date '+%F %T') [$cat/$lvl] $msg" >> "$QPKG_ROOT/log/barnacle.log"
    syslog_send "$lvl" "$cat" "$msg"
    [ -x "$R/notify.sh" ] && ( "$R/notify.sh" send "$lvl" "$cat" "$msg" >/dev/null 2>&1 & )
    return 0
}

syslog_send(){ # RFC 3164 over UDP via bash /dev/udp (busybox logger cannot log remotely)
    [ -n "${SYSLOG_HOST:-}" ] || return 0
    case $1 in critical) s=2;; error) s=3;; warning) s=4;; *) s=6;; esac
    pri=$(( ${SYSLOG_FACILITY:-16} * 8 + s ))
    line="<$pri>$(date '+%b %e %H:%M:%S') $(hostname) barnacle: [Barnacle:$2] $3"
    /bin/bash -c 'printf "%s" "$1" > /dev/udp/$2/$3' _ "$line" "$SYSLOG_HOST" "${SYSLOG_PORT:-514}" 2>/dev/null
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
    var=HEARTBEAT_URL_$(echo "$1" | tr 'a-z-' 'A-Z_'); eval "u=\${$var:-}"
    [ -n "$u" ] || return 0
    # message goes into a URL query: keep only safe characters (file names can contain anything)
    m=$(printf '%s' "${3:-$2}" | tr -c 'A-Za-z0-9._-' ' ' | tr -s ' ' | sed 's/ /%20/g' | cut -c1-200)
    case ${HEARTBEAT_STYLE:-healthchecks} in
        healthchecks) case $2 in start) u="$u/start";; fail) u="$u/fail";; esac;;
        uptimekuma) case $2 in start) return 0;; fail) u="$u?status=down&msg=$m";; *) u="$u?status=up&msg=$m";; esac;;
        plain) [ "$2" = ok ] || return 0;;
    esac
    curl_cfg url "$u" | $R/bin/curl -K - -g -fsS -m 15 --retry 2 -o /dev/null 2>/dev/null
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
