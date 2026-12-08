#!/bin/sh
# Fetch extra (third-party) ClamAV signatures listed in etc/extra-sigs.conf.
# Only files that ClamAV can load are installed; clamd is told to reload when anything changed.
R=${BARNACLE_DIR:-/opt/barnacle}   # BARNACLE_DIR is for the tests only
LIST=$R/etc/extra-sigs.conf
CACHE=$R/sigs-cache
DB=$R/db
. $R/lib.sh
[ -f "$LIST" ] || { echo "no $LIST"; exit 0; }
mkdir -p "$CACHE" "$R/tmp"
# one run at a time (cron and the status page button)
L=$QPKG_ROOT/run/sigs.lock
[ -d "$L" ] && [ $(( $(date +%s) - $(stat -c %Y "$L") )) -gt 3600 ] && rmdir "$L" 2>/dev/null
mkdir "$L" 2>/dev/null || { echo "extra signature update already running"; exit 0; }
trap 'rmdir "$L" 2>/dev/null' EXIT
changed=0; failed=""
empty=$R/tmp/sigs-empty.$$; echo test > "$empty"
MAX=${EXTRA_SIGS_MAX_BYTES:-200000000}   # per file, also caps what is unpacked from a zip
grep -vE '^\s*(#|$)' "$LIST" | while read -r name url opt1 opt2; do
    # optional fields: a zip member path and/or sha256=<hex> to pin the download
    member=""; pin=""
    for o in $opt1 $opt2; do case $o in sha256=*) pin=${o#sha256=};; *) member=$o;; esac; done
    case $name in ''|.*|*[!A-Za-z0-9._-]*) echo "skip bad name $name"; continue;; esac
    case $name in
        *.yar|*.yara|*.ndb|*.hdb|*.hsb|*.ldb|*.cdb|*.mdb|*.msb|*.ftm|*.pdb|*.gdb|*.wdb|*.idb) ;;
        *.ign|*.ign2|*.fp|*.sfp)
            # allow-lists can silence any detection, including the official ones
            if [ "${EXTRA_SIGS_ALLOW_WHITELISTS:-no}" != yes ]; then
                echo "$name: allow-list files are disabled (EXTRA_SIGS_ALLOW_WHITELISTS=yes to enable)"
                [ -f "$DB/$name" ] && rm -f -- "$DB/$name" && echo "$name" >> $R/tmp/sigs-changed.$$
                continue
            fi;;
        *) echo "skip $name: not a ClamAV signature file type"; continue;;
    esac
    case $url in https://*) ;; *) echo "skip $name: only https:// sources are allowed"; continue;; esac
    dl=$CACHE/$name.download
    # -z: only download when the server copy is newer than ours
    if [ -f "$dl" ]; then zflag="-z $dl"; else zflag=""; fi
    # shellcheck disable=SC2086
    code=$($R/bin/curl -sSL --proto =https --proto-redir =https --max-filesize "$MAX" --max-time 300 --retry 2 \
           -A "barnacle" $zflag -o "$dl.part" -w '%{http_code}' "$url" 2>/dev/null)
    case $code in
        200) if [ -n "$pin" ] && [ "$(sha256sum "$dl.part" | cut -d' ' -f1)" != "$pin" ]; then
                 rm -f "$dl.part"; echo "$name: checksum does not match the pinned sha256"; echo "$name" >> $R/tmp/sigs-failed.$$; continue
             fi
             mv "$dl.part" "$dl";;
        304) rm -f "$dl.part"; [ -f "$DB/$name" ] && continue;;
        *) rm -f "$dl.part"; echo "$name: download failed (HTTP $code)"; echo "$name" >> $R/tmp/sigs-failed.$$; continue;;
    esac
    new=$R/tmp/$name
    if [ -n "$member" ]; then
        unzip -p "$dl" "$member" 2>/dev/null | head -c "$MAX" > "$new"
        [ -s "$new" ] || { echo "$name: $member not in zip"; rm -f "$new"; continue; }
        [ "$(wc -c < "$new")" -lt "$MAX" ] || { echo "$name: unpacked file too large"; rm -f "$new"; echo "$name" >> $R/tmp/sigs-failed.$$; continue; }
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
[ -x $R/yarascan.sh ] && $R/yarascan.sh compile >/dev/null 2>&1
if [ -s $R/tmp/sigs-failed.$$ ]; then
    alert update-failed "extra signatures failed: $(tr '\n' ' ' < $R/tmp/sigs-failed.$$)"; heartbeat sigs fail "download failed"
else heartbeat sigs ok; fi
rm -f $R/tmp/sigs-changed.$$ $R/tmp/sigs-failed.$$
exit 0
