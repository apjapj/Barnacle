# CGI helpers. QTS runs these through its built-in web server as admin, under
# http(s)://<nas>:<system port>/cgi-bin/qpkg/Barnacle/
R=${BARNACLE_DIR:-/opt/barnacle}   # BARNACLE_DIR is for the tests only
. $R/lib.sh
urldecode(){ printf '%b' "$(echo "$1" | sed 's/+/ /g; s/%\([0-9A-Fa-f][0-9A-Fa-f]\)/\\x\1/g')"; }
param(){ # param <name> <querystring>
    echo "$2" | tr '&' '\n' | while IFS='=' read -r k v; do [ "$k" = "$1" ] && { urldecode "$v"; break; }; done
}
html(){ sed -e 's/&/\&amp;/g' -e 's/</\&lt;/g' -e 's/>/\&gt;/g' -e 's/"/\&quot;/g'; }
cookie(){ echo "${HTTP_COOKIE:-}" | tr ';' '\n' | sed 's/^ *//' | awk -F= -v k="$1" '$1==k{print substr($0,length(k)+2); exit}'; }
# Valid QTS admin session? Uses the NAS_SID cookie QTS sets at login.
# Asks QTS's own authLogin.cgi. The public ports redirect HTTP to HTTPS when "force secure
# connection" is on, so try the internal web server (127.0.0.1 only) first, then HTTPS, then HTTP.
qts_auth_xml(){
    ip=$(ps 2>/dev/null | grep '[_]thttpd_' | grep -o -- '-p [0-9]*' | head -1 | cut -d' ' -f2)
    for u in ${ip:+http://127.0.0.1:$ip} https://127.0.0.1:$(/sbin/getcfg Stunnel Port -d 443) \
             http://127.0.0.1:$(/sbin/getcfg System 'Web Access Port' -d 8080); do
        # session id via curl's config on stdin, not on the command line
        r=$(curl_cfg url "$u/cgi-bin/authLogin.cgi?sid=$1" | $R/bin/curl -K - -sk -m 10 2>/dev/null)
        case $r in *authPassed*) echo "$r"; return 0;; esac
    done
    return 1
}
qts_admin(){
    sid=$1; [ -n "$sid" ] || { auth_log "no session cookie"; return 1; }
    case $sid in *[!A-Za-z0-9]*) auth_log "malformed session id"; return 1;; esac
    r=$(qts_auth_xml "$sid") || { auth_log "authLogin.cgi not reachable"; return 1; }
    echo "$r" | grep -q '<authPassed><!\[CDATA\[1\]\]></authPassed>' || { auth_log "session not valid"; return 1; }
    if echo "$r" | grep -q '<isAdmin>'; then
        echo "$r" | grep -q '<isAdmin><!\[CDATA\[1\]\]></isAdmin>' || { auth_log "user is not an administrator"; return 1; }
    else
        # older QTS: no isAdmin field; accept members of the administrators group
        u=$(echo "$r" | sed -n 's/.*<user><!\[CDATA\[\([^]]*\)\]\]><\/user>.*/\1/p' | head -1)
        { [ "$u" = admin ] || id -Gn "$u" 2>/dev/null | grep -qw administrators; } || { auth_log "cannot confirm administrator (user '${u:-?}')"; return 1; }
    fi
    return 0
}
auth_log(){ # why access was refused (never logs the session id); at most once a minute
    [ -n "${AUTH_QUIET:-}" ] && return 0
    st=$QPKG_ROOT/run/auth_log.stamp
    [ -f "$st" ] && [ $(( $(date +%s) - $(stat -c %Y "$st") )) -lt 60 ] && return 0
    touch "$st"
    echo "$(date '+%F %T') [web/info] status page refused for $(printf '%s' "${REMOTE_ADDR:-?}" | tr -cd '0-9a-fA-F:.'): $1" >> "$QPKG_ROOT/log/barnacle.log"
}
token_ok(){ # metrics/status JSON: METRICS_TOKEN (generated at install), or a QTS admin session
    [ "${METRICS_TOKEN:-}" = open ] && return 0          # explicit opt-out
    if [ -n "${METRICS_TOKEN:-}" ]; then
        [ "${HTTP_AUTHORIZATION:-}" = "Bearer $METRICS_TOKEN" ] && return 0
        [ "$(param token "${QUERY_STRING:-}")" = "$METRICS_TOKEN" ] && return 0
    fi
    AUTH_QUIET=1 qts_admin "$(cookie NAS_SID)"
}

# Form token for POST actions: derived from the session with a server-side secret, so the
# session id itself never has to be put into the page.
csrf_token(){
    sec=$QPKG_ROOT/run/csrf.secret
    # create once, atomically (two first requests at the same time must agree on the secret)
    [ -s "$sec" ] || { (umask 077; head -c 64 /dev/urandom | sha256sum | cut -c1-64 > "$sec.$$" && ln "$sec.$$" "$sec" 2>/dev/null; rm -f "$sec.$$"); }
    printf '%s:%s' "$(cat "$sec")" "$1" | sha256sum | cut -c1-40
}

# Response headers: no framing by other sites, no external content, no MIME sniffing.
security_headers(){
    printf 'X-Frame-Options: SAMEORIGIN\r\nX-Content-Type-Options: nosniff\r\nReferrer-Policy: no-referrer\r\n'
    printf "Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; script-src 'sha256-nwAx5jYdjljOlORBqvpoBnu98wPi/EtZP1uMYnrdx7Q='; img-src data:; form-action 'self'; frame-ancestors 'self'; base-uri 'none'\r\n"  # pragma: allowlist-secret  (CSP hash of the inline click-guard script, not a secret)
}
