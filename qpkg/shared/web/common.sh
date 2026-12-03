# CGI helpers. QTS runs these through its built-in web server as admin, under
# http(s)://<nas>:<system port>/cgi-bin/qpkg/Barnacle/
R=/opt/barnacle
. $R/lib.sh
urldecode(){ printf '%b' "$(echo "$1" | sed 's/+/ /g; s/%\([0-9A-Fa-f][0-9A-Fa-f]\)/\\x\1/g')"; }
param(){ # param <name> <querystring>
    echo "$2" | tr '&' '\n' | while IFS='=' read -r k v; do [ "$k" = "$1" ] && { urldecode "$v"; break; }; done
}
html(){ sed -e 's/&/\&amp;/g' -e 's/</\&lt;/g' -e 's/>/\&gt;/g' -e 's/"/\&quot;/g'; }
cookie(){ echo "${HTTP_COOKIE:-}" | tr ';' '\n' | sed 's/^ *//' | awk -F= -v k="$1" '$1==k{print substr($0,length(k)+2); exit}'; }
# Valid QTS admin session? Uses the NAS_SID cookie QTS sets at login.
qts_admin(){
    sid=$1; [ -n "$sid" ] || return 1
    case $sid in *[!A-Za-z0-9]*) return 1;; esac
    port=$(/sbin/getcfg System 'Web Access Port' -d 8080)
    r=$($R/bin/curl -s -m 10 "http://127.0.0.1:$port/cgi-bin/authLogin.cgi?sid=$sid" 2>/dev/null)
    echo "$r" | grep -q '<authPassed><!\[CDATA\[1\]\]></authPassed>' && echo "$r" | grep -q '<isAdmin><!\[CDATA\[1\]\]></isAdmin>'
}
token_ok(){ # metrics/status JSON: open unless METRICS_TOKEN is set
    [ -z "${METRICS_TOKEN:-}" ] && return 0
    [ "$(param token "${QUERY_STRING:-}")" = "$METRICS_TOKEN" ] && return 0
    [ "${HTTP_AUTHORIZATION:-}" = "Bearer $METRICS_TOKEN" ]
}
