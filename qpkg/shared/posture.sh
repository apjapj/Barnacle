#!/bin/sh
# Weekly security check-up of QTS settings (like QNAP Security Counselor, kept current).
#   posture.sh check    report to log/posture-*.log and alert when something is found
R=${BARNACLE_DIR:-/opt/barnacle}   # BARNACLE_DIR is for the tests only
. $R/lib.sh
ST=$QPKG_ROOT/run/health; mkdir -p "$ST"
f=""; n=0
add(){ n=$((n+1)); f="$f
- [$1] $2"; }
ign(){ echo " ${POSTURE_IGNORE:-} " | grep -q " $1 "; }   # POSTURE_IGNORE="upnp ssh-root ..."

ver=$(/sbin/getcfg System Version); model=$(/sbin/getcfg System Model)
case $ver in 4.*|3.*) ign firmware || add firmware "QTS $ver on $model is old; QTS 4.x no longer gets security fixes. Keep the NAS off the internet.";; esac
[ "$(/sbin/getcfg UPnP_Global Enable -d FALSE -f /etc/config/upnpc.conf)" = TRUE ] && ! ign upnp && add upnp "UPnP port forwarding on the router is enabled (myQNAPcloud > Auto Router Configuration). It can expose the NAS to the internet."
[ "$(/sbin/getcfg myQNAPcloud enable -d 0 -f /etc/config/ddns.conf)" = 1 ] && ! ign ddns && add ddns "myQNAPcloud DDNS is enabled; the NAS address is published."
[ "$(/sbin/getcfg CloudLink Enable -d FALSE -f /etc/config/qpkg.conf)" = TRUE ] && ! ign cloudlink && add cloudlink "myQNAPcloud Link (CloudLink) is enabled: the NAS can be reached from the internet through QNAP's relay."
[ "$(/sbin/getcfg LOGIN 'TELNET Enable' -d FALSE)" = TRUE ] && ! ign telnet && add telnet "Telnet is enabled (unencrypted). Turn it off in Control Panel > Telnet/SSH."
if [ "$(/sbin/getcfg LOGIN 'SSH Enable' -d FALSE)" = TRUE ]; then
    sc=/etc/config/ssh/sshd_config
    grep -qiE '^\s*PasswordAuthentication\s+no' $sc || { ign ssh-password || add ssh-password "SSH accepts passwords. Prefer keys only (PasswordAuthentication no)."; }  # pragma: allowlist-secret
    [ "$(/sbin/getcfg LOGIN 'SSH Port' -d 22)" = 22 ] && ! ign ssh-port && add ssh-port "SSH listens on the default port 22."
fi
grep -q '^admin:[^!*]' /etc/shadow 2>/dev/null && ! ign admin && add admin "The default 'admin' account is enabled. QNAP recommends a separate administrator and disabling 'admin'."
[ "$(/sbin/getcfg Stunnel Enable -d 0)" = 1 ] || { ign https || add https "HTTPS for the admin web interface is off."; }
[ "$(/sbin/getcfg System 'Force SSL' -d 0)" = 1 ] || { ign force-https || add force-https "The admin web interface also accepts plain HTTP (port $(/sbin/getcfg System 'Web Access Port' -d 8080))."; }
minp=$(/sbin/getcfg global 'server min protocol' -d NT1 -f /etc/config/smb.conf)
case $minp in NT1|LANMAN*|CORE*) ign smb1 || add smb1 "SMB 1 is allowed (min protocol $minp); WannaCry-style attacks use it. Set the minimum to SMB 2.";; esac
[ "$(/sbin/getcfg FTP Enable -d FALSE)" = TRUE ] && ! ign ftp && add ftp "The FTP server is enabled."
[ "$(/sbin/getcfg QWEB Enable -d 0)" = 1 ] && ! ign web && add web "The Web Server (QWeb) is enabled; keep it off the internet."
[ "$(/sbin/getcfg NTP 'USE NTP Server' -d FALSE)" = TRUE ] || { ign ntp || add ntp "Time synchronisation (NTP) is off. A wrong clock breaks certificate checks, logs and schedules."; }
off=$(cat $ST/clock.offset 2>/dev/null || echo 0); [ "${off#-}" -gt "${CLOCK_MAX_OFFSET:-120}" ] && ! ign clock && add clock "The clock is ${off}s off from internet time."
# security advisories (advisories.sh): QNAP items of the last 90 days that mention QTS or an installed app
A=$QPKG_ROOT/run/advisories/relevant
if [ -s "$A" ] && ! ign advisories; then
    c=$(date -d "@$(( $(now) - 90*86400 ))" '+%F')
    k=$(awk -F'|' -v c="$c" '$1 >= c && $2=="kev"' "$A" | wc -l); a=$(awk -F'|' -v c="$c" '$1 >= c' "$A" | wc -l)
    cr=$(awk -F'|' -v c="$c" '$1 >= c && $4=="CRITICAL"' "$A" | wc -l)
    [ "$a" -gt 0 ] && add advisories "$a security advisor$( [ "$a" = 1 ] && echo y || echo ies) in the last 90 days concern QTS, its components or an installed app$( [ "$k" -gt 0 ] && echo ", $k actively exploited")$( [ "$cr" -gt 0 ] && echo ", $cr critical"); see /opt/barnacle/barnacle.sh advisories"
fi
# QTS's own components whose upstream support has ended (advisories.sh components)
C=$QPKG_ROOT/run/advisories/components
if [ -s "$C" ] && ! ign components; then
    e=$(awk -F'|' '$4==1 {printf "%s %s, ", $1, $2}' "$C")
    [ -n "$e" ] && add components "QTS's own ${e%, } no longer get upstream security fixes, and QNAP does not update them on QTS 4.x. Keep the NAS off the internet."
fi
# internet exposure (exposure.sh, daily)
X=$QPKG_ROOT/run/exposure
if [ -f "$X/exposed" ] && ! ign exposure; then
    why=$(sed -n 's/^- \[exposure-\([a-z]*\)\].*/\1/p' "$X/report" 2>/dev/null | sed 's/^inbound$/connections from the internet/; s/^logins$/logins from the internet/; s/^upnp$/router UPnP port forwards/; s/^lookup$/open ports seen by Shodan/' | tr '\n' ',' | sed 's/,$//; s/,/, /g')
    add exposure "The NAS looks reachable from the internet (${why:-see the report}). See /opt/barnacle/barnacle.sh exposure report."
fi
[ "$(cat "$X/router_upnp" 2>/dev/null)" = on ] && ! ign router-upnp && add router-upnp "UPnP is on in the router; any device on the LAN can open ports to the internet. QNAP recommends turning it off."
fails=$(cat $ST/loginfail.24h 2>/dev/null || echo 0)
week=$(date -d "@$(( $(now) - 604800 ))" '+%F,%T')
top=$(conn_log_tool -q -v -s 1 -l 0 -o 50000 2>/dev/null | awk -F, -v a="$week" 'NR>2 && $10==9 && ($3 "," $4) >= a {ip[$6]++; t++} END{for (k in ip) if (ip[k] >= 5) printf "%s x%d, ", k, ip[k]; print "|" t+0}')
wk=${top##*|}; top=${top%|*}
[ "${wk:-0}" -ge 20 ] && ! ign logins && add logins "$wk failed logins in the last 7 days${top:+ (${top%, })}. Consider IP Access Protection / Network Access Protection."
echo $n > "$ST/posture.count"
rep=$QPKG_ROOT/log/posture-$(date +%Y%m%d).log
{ echo "Security check-up $(date '+%F %T') on $(hostname) ($model, QTS $ver): $n finding(s)"; echo "$f"; echo; echo "Silence a finding with POSTURE_IGNORE=\"<id> ...\" in barnacle.conf."; } > "$rep"
ls -1t $QPKG_ROOT/log/posture-*.log 2>/dev/null | tail -n +13 | xargs rm -f
if [ $n -gt 0 ]; then alert posture "security check-up: $n finding(s):$(echo "$f" | sed 's/^- /  /' | tr '\n' ' ')"; else alert posture-ok "security check-up: no findings"; fi
cat "$rep"
