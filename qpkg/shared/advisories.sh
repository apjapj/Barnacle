#!/bin/sh
# Security advisories for this NAS. Runs daily (ADVISORY_SCHEDULE).
#   advisories.sh check     fetch the feeds, alert on new relevant items
#   advisories.sh list      relevant items seen so far (newest first)
#
# Sources (no API keys needed):
#   kev   CISA Known Exploited Vulnerabilities: QNAP flaws that are actively exploited  -> error
#   nvd   NVD CVEs published by QNAP (security@qnap.com) that name QTS or an installed app -> warning
#         (error when the CVSS severity is CRITICAL)
#   cert  CERT/CC Vulnerability Notes that mention QNAP or QTS                          -> warning
#   qsa   QNAP's own security advisory feed (QSA-yy-nn), which also covers flaws in components
#         QNAP ships (PHP, OpenSSL, Samba, ...); items naming QTS, "multiple QNAP products" or an
#         installed app -> warning (error when QNAP rates it Critical)
#   comp  NVD CVEs that match the exact versions of QTS's own components on this NAS
#         (PHP, Apache, OpenSSL, Samba, OpenSSH) -> warning for HIGH, error for CRITICAL
# Every source records what is already published on its first run and sends one summary.
# Matching is by name only: an alert means "this mentions QTS / an app you have, check it",
# not a confirmed hit on your exact version.
R=${BARNACLE_DIR:-/opt/barnacle}   # BARNACLE_DIR is for the tests only
. $R/lib.sh
A=$QPKG_ROOT/run/advisories; mkdir -p "$A"; chmod 700 "$A"
TMP=$QPKG_ROOT/tmp; mkdir -p "$TMP"
CURL="$R/bin/curl -fsSL --proto =https --proto-redir =https --max-filesize 30000000 -m 120 --retry 2 -A barnacle"
KEV_URL=https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json
NVD_URL=https://services.nvd.nist.gov/rest/json/cves/2.0
CERT_URL=https://kb.cert.org/vuls/atomfeed/
QSA_URL=https://www.qnap.com/en/security-advisory/feed
QSA_PAGE=https://www.qnap.com/en/security-advisory
SEEN=$A/seen            # ids already handled, one per line
REL=$A/relevant         # "date|source|id|severity|summary" for the status page and check-up

clean(){ sed 's/\\n/ /g; s/\\"/"/g; s/[[:cntrl:]]/ /g; s/|/ /g' | tr -s ' ' | cut -c1-"${1:-300}"; }
valid_id(){ case $1 in CVE-[0-9][0-9][0-9][0-9]-[0-9]*|VU#[0-9]*|QSA-[0-9][0-9]-[0-9]*) case $1 in *[!A-Z0-9#-]*) return 1;; esac; return 0;; esac; return 1; }
EXPOSED=$QPKG_ROOT/run/exposure/exposed
urgent(){ [ -f "$EXPOSED" ] && echo " This NAS looks reachable from the internet (see the exposure check), so treat it as urgent."; }
seen(){ grep -qxF "$1" "$SEEN" 2>/dev/null; }

# names of installed apps, for matching (QTS itself always counts)
installed_names(){
    awk -F' = ' '/^\[/{n=substr($0,2,length($0)-2); print n} /^Display_Name = /{print $2}' /etc/config/qpkg.conf 2>/dev/null \
        | sed 's/[[:cntrl:]]//g' | grep -E '^[A-Za-z0-9][A-Za-z0-9 ._+-]{2,}$' | sort -u
}
mentions_installed(){ # $1 = description; prints the first installed app name it mentions
    echo "$1" | grep -qiE '(^|[^A-Za-z])QTS([^A-Za-z]|$)' && ! echo "$1" | grep -qi 'QTS is not affected' && { echo QTS; return 0; }
    installed_names | while IFS= read -r n; do
        echo "$1" | grep -qiF -- "$n" && { echo "$n"; break; }
    done | head -1 | grep . && return 0
    return 1
}

record(){ # source id severity summary [published YYYY-MM-DD]  (new relevant item)
    d=$5; case $d in [0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]) ;; *) d=$(date '+%F');; esac
    echo "$d|$1|$2|$3|$4" >> "$REL"
}

# --- CISA KEV -------------------------------------------------------------------------------
kev(){
    f=$TMP/kev.json
    $CURL -o "$f" "$KEV_URL" 2>/dev/null || { echo "kev: download failed"; return 1; }
    # one record per vulnerability: id|vendor|product|name|dateAdded|ransomware
    awk -F'"' '
        /"cveID":/              {id=$4}
        /"vendorProject":/      {v=$4}
        /"product":/            {p=$4}
        /"vulnerabilityName":/  {n=$4}
        /"dateAdded":/          {d=$4}
        /"knownRansomwareCampaignUse":/ {r=$4}
        /^[[:space:]]*}/        {if (id!="") print id "|" v "|" p "|" n "|" d "|" r; id=v=p=n=d=r=""}
    ' "$f" | grep -i '^[^|]*|QNAP|' > "$TMP/kev.qnap"
    rm -f "$f"
    while IFS='|' read -r id v p n d r; do
        valid_id "$id" || continue
        seen "kev:$id" && continue
        echo "kev:$id" >> "$SEEN"
        s="$(printf '%s %s: %s' "$v" "$p" "$n" | clean 200)"
        [ "$r" = Known ] && s="$s (used in ransomware campaigns)"
        # first run: list what CISA added in the last year, without alerting
        if [ -n "$FIRST" ]; then
            case $d in [0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]) [ "$(echo "$d" | tr -d -)" -gt "$(date -d "@$(( $(now) - 365*86400 ))" '+%Y%m%d')" ] && record kev "$id" EXPLOITED "$s" "$d";; esac
            continue
        fi
        record kev "$id" EXPLOITED "$s" "$d"
        alert advisory-kev "actively exploited QNAP vulnerability added to CISA KEV: $id $s. Check the QNAP advisory; QTS 4.x may have no fix, so keep the NAS off the internet.$(urgent)"
    done < "$TMP/kev.qnap"
    rm -f "$TMP/kev.qnap"
}

# --- NVD: CVEs published by QNAP ----------------------------------------------------------
nvd(){
    # NVD allows at most 120 days per query; look back from the last successful run
    last=$(cat "$A/nvd.last" 2>/dev/null || echo 0)
    start=$(( $(now) - 119*86400 )); [ "$last" -gt "$start" ] && start=$(( last - 86400 ))
    S=$(date -u -d "@$start" +%Y-%m-%dT00:00:00.000Z); E=$(date -u +%Y-%m-%dT23:59:59.999Z)
    f=$TMP/nvd.json
    set --; [ -n "${NVD_API_KEY:-}" ] && set -- -K -
    curl_cfg header "apiKey: ${NVD_API_KEY:-}" | $CURL "$@" -o "$f" \
        "$NVD_URL?sourceIdentifier=security@qnap.com&pubStartDate=$S&pubEndDate=$E&resultsPerPage=2000" 2>/dev/null \
        || { echo "nvd: download failed"; return 1; }
    # one line per CVE
    sed 's/{"cve":{"id"/\n&/g' "$f" | grep '^{"cve":{"id"' > "$TMP/nvd.lines"
    rm -f "$f"
    while IFS= read -r l; do
        id=$(echo "$l" | grep -oE '"id":"CVE-[0-9]{4}-[0-9]+"' | head -1 | cut -d'"' -f4)
        valid_id "$id" || continue
        seen "nvd:$id" && continue
        echo "nvd:$id" >> "$SEEN"
        sev=$(echo "$l" | grep -oE '"baseSeverity":"[A-Z]+"' | head -1 | cut -d'"' -f4)
        pub=$(echo "$l" | grep -oE '"published":"[0-9]{4}-[0-9]{2}-[0-9]{2}' | head -1 | grep -oE '[0-9]{4}-[0-9]{2}-[0-9]{2}$')
        desc=$(echo "$l" | grep -oE '"lang":"en","value":"([^"\\]|\\.)*"' | head -1 | sed 's/^"lang":"en","value":"//; s/"$//' | clean 400)
        hit=$(mentions_installed "$desc") || continue
        [ -n "$FIRST" ] && { record nvd "$id" "${sev:-?}" "$(echo "$desc" | cut -c1-200)" "$pub"; continue; }
        record nvd "$id" "${sev:-?}" "$(echo "$desc" | cut -c1-200)" "$pub"
        cat=advisory; [ "$sev" = CRITICAL ] && cat=advisory-critical
        alert $cat "new QNAP advisory $id (${sev:-severity unknown}) mentions $hit: $(echo "$desc" | cut -c1-220) https://nvd.nist.gov/vuln/detail/$id$(urgent)"
    done < "$TMP/nvd.lines"
    rm -f "$TMP/nvd.lines"
    now > "$A/nvd.last"
}

# --- CERT/CC Vulnerability Notes -------------------------------------------------------------
cert(){
    f=$TMP/cert.xml
    $CURL -o "$f" "$CERT_URL" 2>/dev/null || { echo "cert: download failed"; return 1; }
    sed 's/<entry>/\n<entry>/g' "$f" | grep '^<entry>' | grep -iE 'QNAP|(^|[^A-Za-z])QTS([^A-Za-z]|$)' > "$TMP/cert.hits"
    rm -f "$f"
    while IFS= read -r e; do
        vu=$(echo "$e" | grep -oE 'kb\.cert\.org/vuls/id/[0-9]+' | head -1 | grep -oE '[0-9]+$')
        id="VU#$vu"; valid_id "$id" || continue
        seen "cert:$id" && continue
        echo "cert:$id" >> "$SEEN"
        t=$(echo "$e" | sed -n 's/.*<title[^>]*>\([^<]*\)<\/title>.*/\1/p' | clean 200)
        pub=$(echo "$e" | grep -oE '<(published|updated)>[0-9]{4}-[0-9]{2}-[0-9]{2}' | head -1 | grep -oE '[0-9]{4}-[0-9]{2}-[0-9]{2}$')
        record cert "$id" NOTE "$t" "$pub"
        [ -n "$FIRST" ] && continue
        alert advisory "CERT/CC vulnerability note $id mentions QNAP/QTS: $t https://kb.cert.org/vuls/id/$vu/"
    done < "$TMP/cert.hits"
    rm -f "$TMP/cert.hits"
}

# --- QNAP security advisories (RSS) --------------------------------------------------------------
qsa(){
    f=$TMP/qsa.xml
    $CURL -o "$f" "$QSA_URL" 2>/dev/null || { echo "qsa: download failed"; return 1; }
    init=""; [ -f "$A/qsa.init" ] || init=1
    # one line per item: id|YYYY-MM-DD|title
    tr '\n\r' '  ' < "$f" | sed 's/<item>/\n<item>/g' | grep '^<item>' | while IFS= read -r e; do
        id=$(echo "$e" | grep -oE 'security-advisory/QSA-[0-9]{2}-[0-9]+' | head -1 | sed 's|.*/||')
        e=$(echo "$e" | sed 's/<!\[CDATA\[//g; s/\]\]>//g')
        t=$(echo "$e" | sed -n 's/.*<title>\([^<]*\)<\/title>.*/\1/p' | sed 's/&amp;/\&/g; s/&quot;/"/g; s/&#039;/'"'"'/g; s/&lt;/</g; s/&gt;/>/g' | clean 200)
        # RFC 822 date -> YYYY-MM-DD (BusyBox date cannot parse month names)
        d=$(echo "$e" | sed -n 's/.*<pubDate>[A-Za-z]*, *\([0-9]*\) \([A-Za-z]*\) \([0-9]*\).*/\1 \2 \3/p' \
            | awk '{m=index("JanFebMarAprMayJunJulAugSepOctNovDec", $2); if (m && $3 ~ /^[0-9]{4}$/) printf "%s-%02d-%02d", $3, (m+2)/3, $1}')
        echo "$id|$d|$t"
    done > "$TMP/qsa.items"
    rm -f "$f"
    [ -s "$TMP/qsa.items" ] || { echo "qsa: feed had no items"; return 1; }
    old=$(date -d "@$(( $(now) - 120*86400 ))" '+%F')
    while IFS='|' read -r id d t; do
        valid_id "$id" || continue
        [ -n "$t" ] || continue
        seen "qsa:$id" && continue
        echo "qsa:$id" >> "$SEEN"
        echo "$t" | grep -qi 'not affected' && continue
        if echo "$t" | grep -qiE 'multiple QNAP products|QNAP NAS'; then hit="multiple QNAP products"
        else hit=$(mentions_installed "$t") || continue; fi
        [ -n "$init" ] && [ -n "$d" ] && [ "$(echo "$d" | tr -d -)" -lt "$(echo "$old" | tr -d -)" ] && continue
        # severity and CVE ids from the advisory page
        p=$($CURL "$QSA_PAGE/$id" 2>/dev/null | sed 's/<[^>]*>/ /g; s/&nbsp;/ /g' | tr -s ' \n\r\t' '    ')
        sev=$(echo "$p" | grep -oE 'Severity *:? *(Critical|High|Moderate|Medium|Low)' | head -1 | awk '{print toupper($NF)}' | sed 's/^MODERATE$/MEDIUM/')
        cves=$(echo "$p" | grep -oE 'CVE-[0-9]{4}-[0-9]+' | sort -u | head -5 | tr '\n' ' ')
        record qsa "$id" "${sev:-?}" "$(echo "$t${cves:+ ($cves)}" | sed 's/ )/)/' | clean 220)" "$d"
        [ -n "$init" ] && continue
        cat=advisory; [ "$sev" = CRITICAL ] && cat=advisory-critical
        alert $cat "new QNAP security advisory $id (${sev:-severity unknown}) for $hit: $t${cves:+ ($cves)} $QSA_PAGE/$id. QTS 4.x may get no fix.$(urgent)"
    done < "$TMP/qsa.items"
    rm -f "$TMP/qsa.items"
    if [ -n "$init" ]; then
        touch "$A/qsa.init"
        c=$(grep -c '|qsa|' "$REL" 2>/dev/null); k=$(grep '|qsa|' "$REL" 2>/dev/null | grep -c '|CRITICAL|')
        cat=advisory; [ "${k:-0}" -gt 0 ] && cat=advisory-critical
        [ -n "$FIRST" ] || [ "${c:-0}" = 0 ] || alert $cat "QNAP's own advisory feed is now monitored: $c advisory(ies) from the last 120 days apply to this NAS ($k critical); see the status page.$(urgent)"
    fi
}

# --- QTS's own components (PHP, Apache, OpenSSL, Samba, OpenSSH, Linux) -----------------------
# prints name|version|cpe|eol   (cpe empty = not matched against NVD; eol 1 = upstream support ended)
components(){
    vlt(){ awk -v a="$1" -v b="$2" 'BEGIN{n=split(a,x,/[.]/); split(b,y,/[.]/); for(i=1;i<=n||i<=2;i++){if(x[i]+0<y[i]+0){exit 0} if(x[i]+0>y[i]+0){exit 1}} exit 1}'; }
    v=$(/usr/local/apache/bin/php -v 2>/dev/null | sed -n '1s/^PHP \([0-9][0-9.]*\).*/\1/p')
    [ -n "$v" ] && echo "PHP|$v|cpe:2.3:a:php:php:$v|$(vlt "$v" 8.2 && echo 1 || echo 0)"
    v=$(/usr/local/apache/bin/apache -v 2>/dev/null | sed -n 's/.*Apache\/\([0-9][0-9.]*\).*/\1/p' | head -1)
    [ -n "$v" ] && echo "Apache|$v|cpe:2.3:a:apache:http_server:$v|0"
    v=$(openssl version 2>/dev/null | awk '{print $2}' | grep -E '^[0-9][0-9a-z.]*$')
    [ -n "$v" ] && echo "OpenSSL|$v|cpe:2.3:a:openssl:openssl:$v|$(vlt "$v" 3.0 && echo 1 || echo 0)"
    v=$( (/usr/local/samba/sbin/smbd -V || /usr/sbin/smbd -V) 2>/dev/null | sed -n 's/^Version \([0-9][0-9.]*\).*/\1/p' | head -1)
    [ -n "$v" ] && echo "Samba|$v|cpe:2.3:a:samba:samba:$v|$(vlt "$v" 4.20 && echo 1 || echo 0)"
    v=$(ssh -V 2>&1 | sed -n 's/^OpenSSH_\([0-9.]*\)\(p[0-9]*\)\{0,1\}.*/\1:\2/p' | head -1)
    [ -n "$v" ] && echo "OpenSSH|${v%:}|cpe:2.3:a:openbsd:openssh:${v%:}|0" | sed 's/|\([0-9.]*\):\(p[0-9]*\)|/|\1\2|/'
    v=$(uname -r | grep -oE '^[0-9]+\.[0-9]+(\.[0-9]+)?')
    [ -n "$v" ] && echo "Linux kernel|$v||$(vlt "$v" 5.10 && echo 1 || echo 0)"
    return 0
}

comp(){
    components > "$A/components.new" && mv "$A/components.new" "$A/components"
    init=""; [ -f "$A/comp.init" ] || init=1
    last=$(cat "$A/comp.last" 2>/dev/null || echo 0)
    start=$(( $(now) - 119*86400 )); [ "$last" -gt "$start" ] && start=$(( last - 86400 ))
    S=$(date -u -d "@$start" +%Y-%m-%dT00:00:00.000Z); E=$(date -u +%Y-%m-%dT23:59:59.999Z)
    # first run: what was published recently; later: anything modified since (newly scored CVEs too)
    if [ -n "$init" ]; then W="pubStartDate=$S&pubEndDate=$E"; else W="lastModStartDate=$S&lastModEndDate=$E"; fi
    yago=$(date -d "@$(( $(now) - 365*86400 ))" '+%F')
    set --; [ -n "${NVD_API_KEY:-}" ] && set -- -K -
    bad=""
    while IFS='|' read -r name ver cpe eol; do
        [ -n "$cpe" ] || continue
        case $cpe in *[!A-Za-z0-9:._-]*) continue;; esac
        [ -n "${NVD_API_KEY:-}" ] || sleep 7     # NVD: 5 requests per 30 s without a key
        f=$TMP/comp.json
        curl_cfg header "apiKey: ${NVD_API_KEY:-}" | $CURL "$@" -o "$f" \
            "$NVD_URL?virtualMatchString=$cpe&$W&resultsPerPage=500" 2>/dev/null \
            || { bad="$bad $name"; continue; }
        sed 's/{"cve":{"id"/\n&/g' "$f" | grep '^{"cve":{"id"' > "$TMP/comp.lines"; rm -f "$f"
        while IFS= read -r l; do
            id=$(echo "$l" | grep -oE '"id":"CVE-[0-9]{4}-[0-9]+"' | head -1 | cut -d'"' -f4)
            valid_id "$id" || continue
            seen "comp:$id" && continue
            sev=$(echo "$l" | grep -oE '"baseSeverity":"[A-Z]+"' | head -1 | cut -d'"' -f4)
            [ -n "$sev" ] || continue          # not scored by NVD yet: look again on a later run
            echo "comp:$id" >> "$SEEN"
            pub=$(echo "$l" | grep -oE '"published":"[0-9]{4}-[0-9]{2}-[0-9]{2}' | head -1 | grep -oE '[0-9]{4}-[0-9]{2}-[0-9]{2}$')
            desc=$(echo "$l" | grep -oE '"lang":"en","value":"([^"\\]|\\.)*"' | head -1 | sed 's/^"lang":"en","value":"//; s/"$//' | clean 300)
            [ -n "$pub" ] && [ "$(echo "$pub" | tr -d -)" -lt "$(echo "$yago" | tr -d -)" ] && continue   # old CVE that NVD merely edited
            case $sev in CRITICAL|HIGH) ;; *) continue;; esac
            echo "$desc" | grep -qiE '(on|for) (Microsoft )?Windows|Windows only' && continue   # QTS is Linux
            record comp "$id" "$sev" "$(echo "QTS's $name $ver: $desc" | cut -c1-220)" "$pub"
            [ -n "$init" ] && continue
            cat=advisory; [ "$sev" = CRITICAL ] && cat=advisory-critical
            alert $cat "$id ($sev) affects QTS's own $name $ver on this NAS: $(echo "$desc" | cut -c1-200) https://nvd.nist.gov/vuln/detail/$id. QTS 4.x may get no fix.$(urgent)"
        done < "$TMP/comp.lines"
        rm -f "$TMP/comp.lines"
    done < "$A/components"
    [ -n "$bad" ] && { echo "comp: NVD failed for$bad"; return 1; }
    now > "$A/comp.last"
    if [ -n "$init" ]; then
        touch "$A/comp.init"
        c=$(grep -c '|comp|' "$REL" 2>/dev/null); k=$(grep '|comp|' "$REL" 2>/dev/null | grep -c '|CRITICAL|')
        cat=advisory; [ "${k:-0}" -gt 0 ] && cat=advisory-critical
        [ -n "$FIRST" ] || [ "${c:-0}" = 0 ] || alert $cat "QTS's own components are now matched against NVD: $c high/critical CVE(s) from the last 120 days affect the versions on this NAS ($k critical); see the status page.$(urgent)"
    fi
    return 0
}

check(){
    FIRST=""; [ -s "$SEEN" ] || FIRST=1
    fail=""
    kev  || fail="$fail kev"
    nvd  || fail="$fail nvd"
    cert || fail="$fail cert"
    qsa  || fail="$fail qsa"
    comp || fail="$fail components"
    # keep the relevant list to the last 365 days
    [ -f "$REL" ] && awk -F'|' -v c="$(date -d "@$(( $(now) - 365*86400 ))" '+%F')" '$1 >= c' "$REL" > "$REL.new" && mv "$REL.new" "$REL"
    if [ -n "$FIRST" ]; then
        n=$(wc -l < "$REL" 2>/dev/null || echo 0)
        alert advisory-info "advisory monitoring started: $n QNAP item(s) from the last 120 days mention QTS or an installed app (see the status page); new ones will be reported"
    fi
    [ -n "$fail" ] && alert update-failed "advisory feeds could not be read:$fail"
    heartbeat advisories "$( [ -n "$fail" ] && echo fail || echo ok )"
    return 0
}

case "$1" in
    check) check;;
    components) [ -s "$A/components" ] || components > "$A/components"
        awk -F'|' '{printf "%-13s %-10s %s\n", $1, $2, ($4==1 ? "end-of-life upstream" : "")}' "$A/components";;
    list) [ -s "$REL" ] && sort -r "$REL" | awk -F'|' '{printf "%s  %-5s %-16s %-9s %s\n", $1, $2, $3, $4, $5}' || echo "no relevant advisories";;
    *) echo "Usage: $0 {check|list|components}"; exit 1;;
esac
