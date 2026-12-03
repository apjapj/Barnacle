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
        integrity|update-failed|scan-error|health|posture|login-failures|update-available) echo warning;;
        *) echo info;;
    esac
}

# alert <category> <message>
# Writes to the QTS event log (QTS has 3 levels: critical is logged as error), to
# log/barnacle.log, optional remote syslog, and the notification channels (notify.sh).
# Every message is tagged "[Barnacle:<category>]".
alert(){
    cat=$1; shift; msg=$*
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

json_escape(){ # stdin -> JSON string body
    sed -e 's/\\/\\\\/g' -e 's/"/\\"/g' -e 's/\t/\\t/g' | awk 'BEGIN{ORS=""} NR>1{print "\\n"} {print}'
}

now(){ date +%s; }

# heartbeat <job> start|ok|fail [message]  -> HEARTBEAT_URL_<JOB> (healthchecks.io, Uptime Kuma, plain)
heartbeat(){
    var=HEARTBEAT_URL_$(echo "$1" | tr 'a-z-' 'A-Z_'); eval "u=\${$var:-}"
    [ -n "$u" ] || return 0
    m=$(echo "${3:-$2}" | sed 's/ /%20/g' | cut -c1-200)
    case ${HEARTBEAT_STYLE:-healthchecks} in
        healthchecks) case $2 in start) u="$u/start";; fail) u="$u/fail";; esac;;
        uptimekuma) case $2 in start) return 0;; fail) u="$u?status=down&msg=$m";; *) u="$u?status=up&msg=$m";; esac;;
        plain) [ "$2" = ok ] || return 0;;
    esac
    $R/bin/curl -fsS -m 15 --retry 2 -o /dev/null "$u" 2>/dev/null
}

# vt_lookup <file>: VirusTotal hash lookup (only when VT_API_KEY is set). Prints a short verdict.
vt_lookup(){
    [ -n "${VT_API_KEY:-}" ] && [ -f "$1" ] || return 0
    h=$(sha256sum "$1" | cut -d' ' -f1)
    r=$($R/bin/curl -sS -m 20 -H "x-apikey: $VT_API_KEY" "https://www.virustotal.com/api/v3/files/$h" 2>/dev/null)
    mal=$(echo "$r" | grep -o '"malicious": *[0-9]*' | head -1 | grep -o '[0-9]*$')
    tot=$(echo "$r" | grep -oE '"(harmless|malicious|suspicious|undetected)": *[0-9]+' | head -4 | grep -oE '[0-9]+$' | awk '{s+=$1} END{print s+0}')
    if [ -n "$mal" ]; then echo "VirusTotal: $mal/$tot engines flag sha256 $h"
    else echo "VirusTotal: hash $h not known"; fi
}
