#!/bin/sh
# Ransomware early warning. Runs every 2 minutes (RANSOM_SCHEDULE).
#   canary.sh deploy     place canary files in each share in CANARY_SHARES
#   canary.sh check      verify canaries, look for ransom notes/extensions, SMB rename/delete bursts
#   canary.sh remove     delete the canary files
#   canary.sh resume     restart file sharing after CANARY_ACTION=stop-sharing fired
#   canary.sh rearm      after a false alarm: fresh canaries, forget the alarm
#   canary.sh status
#
# Three independent kinds of evidence are collected:
#   canary  - a canary file was changed, deleted, renamed or replaced by a link
#   names   - a new file with a ransom-note name or a ransomware extension appeared
#   burst   - one client deleted/renamed many files in 5 minutes (QTS connection log)
# Any of them raises a critical alert. File sharing is only stopped (CANARY_ACTION=stop-sharing)
# when a delete/rename burst (real mass changes by one client) is seen together with at least one
# other kind within 30 minutes. A single user deleting a canary and creating "x.encrypted"
# therefore raises the alarm but cannot switch off sharing for everyone.
R=${BARNACLE_DIR:-/opt/barnacle}   # BARNACLE_DIR is for the tests only
. $R/lib.sh
C=$QPKG_ROOT/canary; mkdir -p "$C"; chmod 700 "$C"
MAN=$C/manifest
SHARES=${CANARY_SHARES:-$SCAN_PATHS}
# per-install random part, so ransomware cannot skip canaries by a fixed, published name
[ -s "$C/tag" ] || (umask 077; head -c 32 /dev/urandom | sha256sum | cut -c1-6 > "$C/tag")
TAG=$(tr -cd 'a-f0-9' < "$C/tag" | cut -c1-6)
NAMES="!000-canary-do-not-touch-$TAG.docx zzz-canary-do-not-touch-$TAG.xlsx"
# ransom notes and encrypted-file extensions of NAS ransomware families (DeadBolt, Qlocker,
# eCh0raix/QNAPCrypt, AgeLocker, Checkmate) plus common generic ones
NOTE_GLOBS='*README_FOR_DECRYPT* !!!_READ_ME* *DECRYPT_INSTRUCTION* *HOW_TO_DECRYPT* *HOW_TO_RECOVER* *RECOVER-FILES* *_readme_.txt !_!_READ_ME*'
EXT_GLOBS='*.deadbolt *.encrypt *.encrypted *.locked *.crypt *.crypted *.age *.checkmate *.qlocker *.cryptolocker'
REPEAT_MIN=${CANARY_REALERT_MINUTES:-30}
NAME_CAP=50000   # per share; reaching it is itself treated as evidence (mass renaming)

remove_canaries(){
    while read -r h f; do
        case $f in /share/*) [ -L "$f" ] || [ -f "$f" ] && rm -f -- "$f";; esac
    done < "$MAN" 2>/dev/null
    rm -f "$MAN"
}

deploy(){
    : > "$MAN.new"
    for s in $SHARES; do
        d=$(readlink -f "$s") || continue; [ -d "$d" ] || continue
        for n in $NAMES; do
            f=$d/$n
            # never write through a symlink someone planted under a canary name
            [ -L "$f" ] && rm -f -- "$f"
            if [ ! -f "$f" ]; then
                ( set -C; {   echo "This is a ransomware canary file placed by Barnacle on $(hostname)."
                    echo "Do not open, edit, rename or delete it: any change raises a critical alert."
                    echo "To remove canaries: /opt/barnacle/barnacle.sh canary remove"
                    head -c 20000 /dev/urandom | tr -dc 'A-Za-z0-9+/' | sed 's/.\{76\}/&\n/g'
                } > "$f" ) 2>/dev/null || continue
                chmod 644 "$f"
            fi
            [ -f "$f" ] && [ ! -L "$f" ] || continue
            # manifest: "<sha256> <path>" (hash first, so paths with spaces survive)
            echo "$(sha256sum "$f" | cut -d' ' -f1) $f" >> "$MAN.new"
        done
    done
    mv "$MAN.new" "$MAN"
    find_names > "$C/known-names"      # what already exists is the baseline for "new" names
    echo "canaries: $(wc -l < "$MAN") files in $(echo $SHARES | wc -w) shares"
}

# All files in the shares whose names look like ransom notes or encrypted files (sorted).
# QTS's own folders are skipped only at the share root; a sub-folder named "@Recycle" is searched.
find_names(){
    NICE=""; command -v nice >/dev/null 2>&1 && NICE="nice -n 15"
    set -f; expr=""
    for g in $NOTE_GLOBS $EXT_GLOBS; do expr="${expr:+$expr -o }-name $g"; done
    for s in $SHARES; do
        d=$(readlink -f "$s") || continue
        # shellcheck disable=SC2086
        $NICE find "$d" \( -path "$d/@Recycle" -o -path "$d/.@__thumb" -o -path "$d/@Recently-Snapshot" \) -prune -o \
            -type f \( $expr \) -print 2>/dev/null | head -"$NAME_CAP"
    done | sed 's/[[:cntrl:]]/?/g' | sort -u
    set +f
}

stop_sharing(){
    for s in smb.sh atalk.sh nfs ftp.sh; do [ -x /etc/init.d/$s ] && /etc/init.d/$s stop >/dev/null 2>&1; done
    touch "$C/sharing-stopped"
}

trip(){ # $1 = summary, $2 = kinds of evidence in the last 30 min, $3 = 1 if one was a burst
    echo "$(date '+%F %T') [$2 kind(s)] $(echo "$1" | cut -c1-1000)" >> "$C/tripped"
    tail -200 "$C/tripped" > "$C/tripped.new" && mv "$C/tripped.new" "$C/tripped"
    act=""
    if [ "${CANARY_ACTION:-alert}" = stop-sharing ] && [ ! -f "$C/sharing-stopped" ]; then
        if [ "$3" = 1 ] && [ "$2" -ge 2 ]; then
            stop_sharing; act=" File sharing (SMB/AFP/NFS/FTP) has been STOPPED; resume with: /opt/barnacle/barnacle.sh canary resume"
        else
            act=" (File sharing left running: it is stopped only when a delete/rename burst from a client is seen together with another kind of evidence.)"
        fi
    fi
    # rate limit: the same alarm again only after REPEAT_MIN minutes; anything new alerts at once
    key=$(printf '%s %s' "$1" "$act" | md5sum | cut -c1-16)
    last=$(cat "$C/last-alert" 2>/dev/null)
    if [ "${last%% *}" = "$key" ] && [ $(( $(now) - ${last##* } )) -lt $(( REPEAT_MIN * 60 )) ]; then
        return 0
    fi
    echo "$key $(now)" > "$C/last-alert"
    alert canary "POSSIBLE RANSOMWARE: $1.$act"
}

check(){
    # canary names without the per-install tag (pre-0.1.4): replace them quietly
    if [ ! -s "$MAN" ] || ! grep -q -- "-$TAG\." "$MAN" || ! head -1 "$MAN" | grep -qE '^[0-9a-f]{64} /'; then
        remove_canaries; deploy >/dev/null; return 0
    fi
    problems=""
    evidence(){ echo "$1 $(now)" >> "$C/evidence"; }
    c=""
    while read -r h f; do
        if [ -L "$f" ]; then c="$c; replaced by a link: $f"
        elif [ ! -f "$f" ]; then c="$c; deleted or renamed: $f"
        elif [ "$(sha256sum "$f" | cut -d' ' -f1)" != "$h" ]; then c="$c; modified: $f"
        fi
    done < "$MAN"
    [ -n "$c" ] && { problems="$problems$c"; evidence canary; }
    # new ransom-note or encrypted-file names (every 10 minutes; compares with what was there
    # before, so a note with a faked old date is still noticed)
    if [ "${RANSOM_FIND:-yes}" = yes ] && [ $(( $(now) - $(stat -c %Y "$C/known-names" 2>/dev/null || echo 0) )) -ge 540 ]; then
        find_names > "$C/names.now"
        # (BusyBox grep -v -f <empty file> prints nothing, so handle "nothing known yet" apart)
        if [ -s "$C/known-names" ]; then new=$(grep -vxF -f "$C/known-names" "$C/names.now")
        else new=$(cat "$C/names.now"); fi
        mv "$C/names.now" "$C/known-names"
        # thousands of matching names (or the search cap reached) means mass renaming in itself
        if [ "$(wc -l < "$C/known-names")" -ge "$NAME_CAP" ]; then
            problems="$problems; more than $NAME_CAP files with ransomware-like names"; evidence names
        fi
        if [ -n "$new" ]; then
            problems="$problems; $(echo "$new" | wc -l) new ransom-note or encrypted-file name(s): $(echo "$new" | head -5 | tr '\n' ' ')"
            evidence names
        fi
    fi
    # SMB/AFP/FTP delete+rename burst per client IP in the last 5 minutes (QTS connection log)
    th=${CONNLOG_BURST_THRESHOLD:-300}
    if [ "$th" -gt 0 ]; then
        cut=$(date -d "@$(( $(now) - 300 ))" '+%F,%T' 2>/dev/null)
        # trusted clients (CONNLOG_TRUSTED_CLIENTS, IPs) and a snooze ("canary snooze <min>") do not
        # silence the check: their bursts count only together with a canary or ransom-note finding
        snoozed=0; [ "$(cat "$C/snooze-until" 2>/dev/null || echo 0)" -gt "$(now)" ] && snoozed=1
        bursts=$(conn_log_tool -q -v -s 1 -l 0 -o 5000 2>/dev/null | awk -F, -v c="$cut" -v th="$th" -v tr=" ${CONNLOG_TRUSTED_CLIENTS:-} " -v sn=$snoozed '
            NR>2 && ($3 "," $4) >= c && ($10==1 || $10==8) {n[$6 " (" $5 ")"]++; ip[$6 " (" $5 ")"]=$6}
            END{for (k in n) if (n[k] >= th) printf "%s %s: %d deletes/renames in 5 min\n", ((sn || index(tr, " " ip[k] " ")) ? "T" : "U"), k, n[k]}')
        ub=$(echo "$bursts" | sed -n 's/^U /; /p' | tr -d '\n' | sed 's/; $//')
        tb=$(echo "$bursts" | sed -n 's/^T /; /p' | tr -d '\n' | sed 's/; $//')
        [ -n "$ub" ] && { problems="$problems$ub (if this was a planned bulk move: barnacle.sh canary snooze 120, or add the IP to CONNLOG_TRUSTED_CLIENTS)"; evidence burst; }
        if [ -n "$tb" ]; then
            echo "$(date '+%F %T') ${tb#; }" >> "$C/trusted-bursts"; tail -200 "$C/trusted-bursts" > "$C/tb.new" && mv "$C/tb.new" "$C/trusted-bursts"
            [ -n "$problems" ] && { problems="$problems$tb (trusted client)"; evidence burst; }
        fi
    fi
    # different kinds seen within the last 30 minutes count together (they may show up in
    # separate runs, e.g. a canary at 10:00 and ransom notes at 10:04)
    kinds=$(awk -v t=$(( $(now) - 1800 )) '$2 >= t {k[$1]=1} END{n=0; for (x in k) n++; print n}' "$C/evidence" 2>/dev/null)
    hasburst=$(awk -v t=$(( $(now) - 1800 )) '$1=="burst" && $2 >= t {b=1} END{print b+0}' "$C/evidence" 2>/dev/null)
    [ -f "$C/evidence" ] && awk -v t=$(( $(now) - 1800 )) '$2 >= t' "$C/evidence" > "$C/evidence.new" && mv "$C/evidence.new" "$C/evidence"
    if [ -n "$problems" ]; then trip "${problems#; }" "${kinds:-1}" "${hasburst:-0}"; heartbeat canary fail "ransomware indicators"; return 1; fi
    heartbeat canary ok
    return 0
}

case "$1" in
    deploy) deploy;;
    check) check;;
    remove) remove_canaries; echo removed;;
    resume) for s in smb.sh atalk.sh nfs ftp.sh; do [ -x /etc/init.d/$s ] && /etc/init.d/$s start >/dev/null 2>&1; done
            rm -f "$C/sharing-stopped" "$C/last-alert" "$C/evidence"; mv "$C/tripped" "$C/tripped.$(date +%Y%m%d%H%M%S)" 2>/dev/null
            remove_canaries; deploy; alert service "file sharing resumed, canaries re-armed";;
    rearm) mv "$C/tripped" "$C/tripped.$(date +%Y%m%d%H%M%S)" 2>/dev/null; rm -f "$C/last-alert" "$C/evidence"; remove_canaries; deploy;;
    snooze) m=${2:-120}; case $m in ''|*[!0-9]*) echo "Usage: $0 snooze <minutes>"; exit 1;; esac
            echo $(( $(now) + m * 60 )) > "$C/snooze-until"
            echo "delete/rename bursts alert only together with other evidence for $m min (until $(date -d "@$(cat "$C/snooze-until")" '+%F %H:%M'))"
            alert service "ransomware burst alerts snoozed for $m min";;
    status) [ -f "$C/tripped" ] && { echo "TRIPPED:"; tail -5 "$C/tripped"; } || echo "armed"; [ -s "$MAN" ] && wc -l < "$MAN" | sed 's/$/ canary files/';;
    *) echo "Usage: $0 {deploy|check|remove|resume|rearm|snooze [minutes]|status}"; exit 1;;
esac
