#!/bin/sh
# Is this NAS reachable from the internet? QNAP's own advice is that it should not be.
#   exposure.sh sample    note inbound connections from public addresses (health run, every 15 min)
#   exposure.sh check     full check (daily, EXPOSURE_SCHEDULE), alerts and writes the report
#   exposure.sh report    print the last report
#
# Evidence, strongest first:
#   inbound   connections to the NAS from public internet addresses (connection tracking table,
#             live connections, and the QTS connection log: logins and file access)
#   upnp      port forwards on the router (UPnP IGD) that point at this NAS; also tells whether
#             the router's UPnP is on at all
#   lookup    opt-in (EXPOSURE_LOOKUP=yes): Shodan InternetDB's record of open ports on the public
#             IP address. This sends the public IP address to Shodan, so it is off by default.
#   services  services listening on every address that are risky when forwarded (VNC, Docker API,
#             Download Station, Plex, ...) - information only
R=${BARNACLE_DIR:-/opt/barnacle}   # BARNACLE_DIR is for the tests only
. $R/lib.sh
X=$QPKG_ROOT/run/exposure; mkdir -p "$X"; chmod 700 "$X"
IN=$X/inbound            # "YYYY-MM-DD HH:MM|address|port|source" seen from the internet
REP=$X/report
UPNPC=/usr/bin/upnpc-static; [ -x $UPNPC ] || UPNPC=$(command -v upnpc-static || command -v upnpc || true)

# addresses of this NAS, one per line (IPv4 from ip or ifconfig, IPv6 from /proc in full form)
my_addrs(){
    { ip -o -4 addr show 2>/dev/null | awk '{sub(/\/.*/,"",$4); print $4}'
      ifconfig 2>/dev/null | sed -n 's/.*inet addr:\([0-9.]*\).*/\1/p'
      awk '{print $1}' /proc/net/if_inet6 2>/dev/null | sed 's/\(....\)/\1:/g; s/:$//'
    } | sort -u
}
# on-link networks of the NAS: "v4 a.b.c.d/len" and "v6 <first 16 hex digits>" (a LAN client
# that uses its global IPv6 address or a public IPv4 subnet is not "the internet")
my_nets(){
    { ip -o -4 addr show 2>/dev/null | awk '{print $4}'
      ifconfig 2>/dev/null | sed -n 's/.*inet addr:\([0-9.]*\).*Mask:\([0-9.]*\).*/\1 \2/p' | awk '{
          split($2,m,"."); l=0; for(i=1;i<=4;i++){x=m[i]+0; while(x>0){l+=x%2; x=int(x/2)}} print $1 "/" l}'
    } | sort -u | sed 's/^/v4 /'
    awk '$1 !~ /^fe80/ && $1 !~ /^0+1$/ {print "v6 " substr($1,1,16)}' /proc/net/if_inet6 2>/dev/null | sort -u
}

# filter: reads "address rest..." lines, prints "address rest..." only for internet addresses
# (one awk for the whole stream; IPv6 is expanded so prefixes compare reliably)
public_only(){
    awk -v nets="$(my_nets | tr '\n' ';')" '
    function ip4(a,  o){ split(a,o,"."); return ((o[1]*256+o[2])*256+o[3])*256+o[4] }
    function exp6(a,  h,n,i,j,out,parts,miss,k){
        a=tolower(a); n=split(a,h,":"); out=""
        if (index(a,"::")) { miss=8-(n-1); if (a ~ /^::/) miss++; if (a ~ /::$/) miss++ } else miss=0
        for (i=1;i<=n;i++) {
            if (h[i]=="" ) { if (miss>0) { for (k=0;k<miss;k++) out=out "0000"; miss=0 } ; continue }
            out=out substr("0000" h[i], length(h[i])+1) }
        return out }
    BEGIN{ c=split(nets,N,";"); for(i=1;i<=c;i++){ split(N[i],f," "); if (f[1]=="v4"){ split(f[2],q,"/"); n4++; net[n4]=ip4(q[1]); len[n4]=q[2]+0 } else if (f[1]=="v6") p6[f[2]]=1 } }
    {
        a=tolower($1); sub(/^::ffff:/,"",a); sub(/^\[/,"",a); sub(/\]$/,"",a)
        if (a ~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/) {
            split(a,o,".")
            if (o[1]==10 || o[1]==127 || o[1]==0 || o[1]>=224) next
            if (o[1]==169 && o[2]==254) next
            if (o[1]==172 && o[2]>=16 && o[2]<=31) next
            if (o[1]==192 && o[2]==168) next
            if (o[1]==100 && o[2]>=64 && o[2]<=127) next      # carrier NAT / Tailscale
            if (o[1]==198 && (o[2]==18 || o[2]==19)) next
            v=ip4(a); for (i=1;i<=n4;i++) { d=2^(32-len[i]); if (int(v/d)==int(net[i]/d)) next }
        } else if (a ~ /^[0-9a-f:]+$/ && a ~ /:/) {
            x=exp6(a); if (length(x)!=32) next
            if (x ~ /^0{31}[01]$/ || x ~ /^fe[89ab]/ || x ~ /^f[cdf]/) next
            if (substr(x,1,16) in p6) next
        } else next
        $1=a; print
    }'
}

ports_listening(){ netstat -tlnW 2>/dev/null | awk 'NR>2{n=split($4,p,":"); print p[n]}' | sort -un; }

sample(){
    mine=" $(my_addrs | tr '\n' ' ') "
    lp=" $(ports_listening | tr '\n' ' ') "
    t=$(date '+%F %H:%M')
    {
        # connection tracking: original direction src -> dst; inbound when dst is this NAS
        cat /proc/net/nf_conntrack /proc/net/ip_conntrack 2>/dev/null | awk -v mine="$mine" -v lp="$lp" '
            { s=""; d=""; dp=""
              for (i=1;i<=NF;i++) {
                  if (s=="" && $i ~ /^src=/) s=substr($i,5)
                  else if (d=="" && $i ~ /^dst=/) d=substr($i,5)
                  else if (dp=="" && $i ~ /^dport=/) dp=substr($i,7) }
              if (index(mine, " " d " ") && index(lp, " " dp " ")) print s, dp, "conntrack" }'
        # live TCP connections to a listening port of the NAS (-W: full IPv6 addresses)
        netstat -tnW 2>/dev/null | awk -v lp="$lp" 'NR>2 && $6=="ESTABLISHED" {
            n=split($4,l,":"); a=$5; sub(/:[0-9]+$/,"",a)
            if (index(lp, " " l[n] " ")) print a, l[n], "netstat" }'
    } | public_only | awk -v t="$t" '{print t "|" $1 "|" $2 "|" $3}' | sort -u >> "$IN"
    # keep 30 days, one line per address+port per day
    c=$(date -d "@$(( $(now) - 30*86400 ))" '+%F')
    [ -f "$IN" ] && awk -F'|' -v c="$c" 'substr($1,1,10) >= c { k=substr($1,1,10) "|" $2 "|" $3; if (!(k in s)) { s[k]=1; print } }' "$IN" > "$IN.new" && mv "$IN.new" "$IN"
    return 0
}

# connection log (logins, file access): public client addresses in the last 7 days, "count address"
connlog_public(){
    week=$(date -d "@$(( $(now) - 604800 ))" '+%F,%T')
    conn_log_tool -q -v -s 1 -l 0 -o 50000 2>/dev/null \
        | awk -F, -v a="$week" 'NR>2 && ($3 "," $4) >= a {print $6}' | public_only | sort | uniq -c | sort -rn
}

# router UPnP: prints "on" or "off"/"none" in the first line, then "proto ext->int:port desc" for this NAS
upnp_list(){
    [ -n "$UPNPC" ] || { echo "none"; return 0; }
    out=$($UPNPC -l 2>/dev/null)
    echo "$out" | grep -q 'Found valid IGD' || { echo "off"; return 0; }
    echo "on"
    # the router's WAN address; behind carrier NAT or a second router it is not public
    echo "$out" | sed -n 's/^ExternalIPAddress = \([0-9.]*\)$/\1/p' | head -1 | public_only > "$X/public_ip"
    mine=" $(my_addrs | tr '\n' ' ') "
    echo "$out" | awk -v mine="$mine" '$1 ~ /^[0-9]+$/ && ($2=="TCP" || $2=="UDP") {
        m=$0; sub(/^ *[0-9]+ +(TCP|UDP) +/,"",m)
        split(m,x,"->"); ext=x[1]; gsub(/ /,"",ext); rest=x[2]; sub(/^ */,"",rest)
        split(rest,y,/[: ]/); ip=y[1]
        if (index(mine, " " ip " ")) { d=rest; sub(/^[^ ]* */,"",d); gsub(/[^A-Za-z0-9 ._()-]/,"",d); print $2, ext "->" y[1] ":" y[2], d } }'
}

# opt-in: public IP from the router (UPnP) or, failing that, from api.ipify.org; then Shodan InternetDB
shodan(){
    ip=$(cat "$X/public_ip" 2>/dev/null)
    case $ip in [0-9]*.[0-9]*.[0-9]*.[0-9]*) ;; *) ip=$($R/bin/curl -fsS -m 20 --proto =https https://api.ipify.org 2>/dev/null | public_only);; esac
    case $ip in *[!0-9.]*|"") echo "unknown"; return 1;; esac
    j=$($R/bin/curl -sS -m 30 --proto =https -A barnacle "https://internetdb.shodan.io/$ip" 2>/dev/null) || { echo "unknown"; return 1; }
    echo "$j" | grep -q '"detail": *"No information available"' && { echo "none"; return 0; }
    echo "$j" | grep -q '"ip": *"' || { echo "unknown"; return 1; }    # rate limit or error page
    p=$(echo "$j" | sed -n 's/.*"ports": *\[\([0-9, ]*\)\].*/\1/p' | tr -d ' ')
    v=$(echo "$j" | grep -oE 'CVE-[0-9]{4}-[0-9]+' | sort -u | wc -l)
    [ -n "$p" ] && echo "ports=$p vulns=$v" || echo "none"
}

# listening on every address and risky when forwarded (port:what)
RISKY="5900:VM console (VNC)
2375:Docker API without TLS
2376:Docker API
4433:Download Station
6881:Download Station (BitTorrent)
8200:DLNA media server
32400:Plex
514:syslog receiver
631:printer server (CUPS)
3493:UPS server (NUT)
6607:Ganglia
6608:Ganglia
3306:MySQL
8889:media library server
548:AFP file sharing
445:SMB file sharing
2049:NFS
111:portmap
21:FTP
23:Telnet"
services(){
    all=" $(netstat -tln 2>/dev/null | awk 'NR>2 && ($4 ~ /^0\.0\.0\.0:/ || $4 ~ /^:::/) {n=split($4,p,":"); print p[n]}' | sort -un | tr '\n' ' ') "
    echo "$RISKY" | while IFS=: read -r p w; do case $all in *" $p "*) echo "$p $w";; esac; done
}

check(){
    sample
    f=""; n=0; exposed=""
    add(){ n=$((n+1)); f="$f
- [$1] $2"; }
    wk=$(date -d "@$(( $(now) - 7*86400 ))" '+%F')
    ib=$(awk -F'|' -v c="$wk" 'substr($1,1,10) >= c {print $2 " port " $3}' "$IN" 2>/dev/null | sort | uniq -c | sort -rn | head -8 | awk '{printf "%s port %s (%sx), ", $2, $4, $1}')
    [ -n "$ib" ] && { exposed=1; add exposure-inbound "Connections from the internet reached the NAS in the last 7 days: ${ib%, }. A router port forward, DMZ or UPnP mapping is letting them in."; }
    cl=$(connlog_public | head -8 | awk '{printf "%s (%sx), ", $2, $1}')
    [ -n "$cl" ] && { exposed=1; add exposure-logins "The QTS connection log has logins or file access from internet addresses in the last 7 days: ${cl%, }."; }
    u=$(upnp_list); us=$(echo "$u" | head -1); um=$(echo "$u" | tail -n +2)
    if [ -n "$um" ]; then
        exposed=1; add exposure-upnp "The router forwards these ports to the NAS through UPnP: $(echo "$um" | awk '{printf "%s %s %s, ", $1, $2, $3}' | sed 's/, $//'). Turn off UPnP/NAT-PMP in the app that asked for it (or on the router) and remove the forwards."
    fi
    [ "$us" = on ] && add router-upnp "UPnP is on in the router (any device on the LAN can open ports to the internet). QNAP recommends turning it off."
    lk="off"
    if [ "${EXPOSURE_LOOKUP:-no}" = yes ]; then
        lk=$(shodan)
        case $lk in ports=*) exposed=1; add exposure-lookup "Shodan has seen open ports on this network's public address: ${lk#ports=}. Check which of them lead to the NAS.";; esac
    fi
    sv=$(services | awk '{p=$1; $1=""; sub(/^ /,""); printf "%s (%s), ", $0, p}')
    [ -n "$sv" ] && add services "Listening on all addresses (fine on the LAN, risky if forwarded): ${sv%, }."
    if [ -n "$exposed" ]; then touch "$X/exposed"; else rm -f "$X/exposed"; fi
    echo "$n" > "$X/count"
    echo "${us:-none}" > "$X/router_upnp"
    {
        echo "Internet exposure check $(date '+%F %T') on $(hostname): $( [ -n "$exposed" ] && echo "EXPOSED" || echo "no sign of exposure")"
        echo "Router UPnP: ${us:-none}. Internet lookup (EXPOSURE_LOOKUP): $lk."
        [ -z "$(my_addrs)" ] && echo "WARNING: the NAS's own addresses could not be read; inbound checks did not work."
        echo "$f"
        echo
        echo "QNAP's advice: do not expose the NAS to the internet. Remove port forwards and DMZ entries"
        echo "for it, turn off UPnP (QTS and router), myQNAPcloud Link and DDNS, and use a VPN on the router."
    } > "$REP.new" && mv "$REP.new" "$REP"
    # alert on change only (or once a week while it stays exposed)
    # alert key: which kinds of evidence plus the UPnP forwards, never the (changing) addresses
    key=$( { echo "$f" | grep -oE '^- \[(exposure-[a-z]+|router-upnp)\]'; echo "$um"; } | cksum | cut -d' ' -f1)
    lastkey=$(cat "$X/alerted" 2>/dev/null); lastt=$(stat -c %Y "$X/alerted" 2>/dev/null || echo 0)
    if [ -n "$exposed" ]; then
        if [ "$key" != "$lastkey" ] || [ $(( $(now) - lastt )) -gt 604800 ]; then
            alert exposure "the NAS looks reachable from the internet:$(echo "$f" | grep -E '^- \[exposure-' | sed 's/^- /  /' | tr '\n' ' ')"
            echo "$key" > "$X/alerted"
        fi
    else
        [ -f "$X/alerted" ] && alert exposure-ok "no sign of internet exposure any more"
        rm -f "$X/alerted"
    fi
    heartbeat exposure ok
    cat "$REP"
}

case "$1" in
    sample) sample;;
    check) check;;
    report) [ -f "$REP" ] && cat "$REP" || echo "The exposure check has not run yet.";;
    *) echo "Usage: $0 {sample|check|report}"; exit 1;;
esac
