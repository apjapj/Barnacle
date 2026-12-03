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
# The first run records everything already published and sends one summary instead of a flood.
# Matching is by name only: an alert means "this mentions QTS / an app you have, check it",
# not a confirmed hit on your exact version.
R=/opt/barnacle
. $R/lib.sh
A=$QPKG_ROOT/run/advisories; mkdir -p "$A"; chmod 700 "$A"
TMP=$QPKG_ROOT/tmp; mkdir -p "$TMP"
CURL="$R/bin/curl -fsSL --proto =https --proto-redir =https --max-filesize 30000000 -m 120 --retry 2 -A barnacle"
KEV_URL=https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json
NVD_URL=https://services.nvd.nist.gov/rest/json/cves/2.0
CERT_URL=https://kb.cert.org/vuls/atomfeed/
SEEN=$A/seen            # ids already handled, one per line
REL=$A/relevant         # "date|source|id|severity|summary" for the status page and check-up

clean(){ sed 's/\\n/ /g; s/\\"/"/g; s/[[:cntrl:]]/ /g; s/|/ /g' | tr -s ' ' | cut -c1-"${1:-300}"; }
valid_id(){ case $1 in CVE-[0-9][0-9][0-9][0-9]-[0-9]*|VU#[0-9]*) case $1 in *[!A-Z0-9#-]*) return 1;; esac; return 0;; esac; return 1; }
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
            case $d in [0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]) [ "$d" \> "$(date -d "@$(( $(now) - 365*86400 ))" '+%F')" ] && record kev "$id" EXPLOITED "$s" "$d";; esac
            continue
        fi
        record kev "$id" EXPLOITED "$s" "$d"
        alert advisory-kev "actively exploited QNAP vulnerability added to CISA KEV: $id $s. Check the QNAP advisory; QTS 4.x may have no fix, so keep the NAS off the internet."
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
        alert $cat "new QNAP advisory $id (${sev:-severity unknown}) mentions $hit: $(echo "$desc" | cut -c1-220) https://nvd.nist.gov/vuln/detail/$id"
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

check(){
    FIRST=""; [ -s "$SEEN" ] || FIRST=1
    fail=""
    kev  || fail="$fail kev"
    nvd  || fail="$fail nvd"
    cert || fail="$fail cert"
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
    list) [ -s "$REL" ] && sort -r "$REL" | awk -F'|' '{printf "%s  %-5s %-16s %-9s %s\n", $1, $2, $3, $4, $5}' || echo "no relevant advisories";;
    *) echo "Usage: $0 {check|list}"; exit 1;;
esac
