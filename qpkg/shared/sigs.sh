#!/bin/sh
# Fetch extra (third-party) ClamAV signatures listed in etc/extra-sigs.conf.
# Only files that ClamAV can load are installed; clamd is told to reload when anything changed.
R=/opt/barnacle
LIST=$R/etc/extra-sigs.conf
CACHE=$R/sigs-cache
DB=$R/db
. $R/lib.sh
[ -f "$LIST" ] || { echo "no $LIST"; exit 0; }
mkdir -p "$CACHE" "$R/tmp"
changed=0; failed=""
empty=$R/tmp/sigs-empty.$$; echo test > "$empty"
grep -vE '^\s*(#|$)' "$LIST" | while read -r name url member; do
    case $name in */*|..*) echo "skip bad name $name"; continue;; esac
    dl=$CACHE/$(echo "$url" | sed 's|.*/||')
    # -z: only download when the server copy is newer than ours
    if [ -f "$dl" ]; then zflag="-z $dl"; else zflag=""; fi
    # shellcheck disable=SC2086
    code=$($R/bin/curl -sSL --max-time 300 --retry 2 -A "barnacle" $zflag -o "$dl.part" -w '%{http_code}' "$url" 2>/dev/null)
    case $code in
        200) mv "$dl.part" "$dl";;
        304) rm -f "$dl.part"; [ -f "$DB/$name" ] && continue;;
        *) rm -f "$dl.part"; echo "$name: download failed (HTTP $code)"; echo "$name" >> $R/tmp/sigs-failed.$$; continue;;
    esac
    new=$R/tmp/$name
    if [ -n "$member" ]; then unzip -p "$dl" "$member" > "$new" 2>/dev/null || { echo "$name: $member not in zip"; rm -f "$new"; continue; }
    else cp "$dl" "$new"; fi
    if [ -f "$DB/$name" ] && cmp -s "$new" "$DB/$name"; then rm -f "$new"; continue; fi
    if $R/bin/clamscan --no-summary -d "$new" "$empty" >/dev/null 2>$R/tmp/sigs-err.$$; then
        mv "$new" "$DB/$name"; echo "$name: updated"; echo "$name" >> $R/tmp/sigs-changed.$$
    else
        echo "$name: does not load in ClamAV, kept previous copy"; head -3 $R/tmp/sigs-err.$$
        rm -f "$new"; echo "$name" >> $R/tmp/sigs-failed.$$
    fi
done
rm -f "$empty" $R/tmp/sigs-err.$$
if [ -s $R/tmp/sigs-changed.$$ ]; then
    n=$(wc -l < $R/tmp/sigs-changed.$$)
    pid_alive $R/run/clamd.pid && $R/bin/clamdscan --reload >/dev/null 2>&1
    alert sigs "extra signatures updated: $(tr '\n' ' ' < $R/tmp/sigs-changed.$$)"
fi
if [ -s $R/tmp/sigs-failed.$$ ]; then
    alert update-failed "extra signatures failed: $(tr '\n' ' ' < $R/tmp/sigs-failed.$$)"; heartbeat sigs fail "download failed"
else heartbeat sigs ok; fi
rm -f $R/tmp/sigs-changed.$$ $R/tmp/sigs-failed.$$
exit 0
