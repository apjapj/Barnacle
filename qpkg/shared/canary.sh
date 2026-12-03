#!/bin/sh
# Ransomware early warning. Runs every 2 minutes (RANSOM_SCHEDULE).
#   canary.sh deploy     place canary files in each share in CANARY_SHARES
#   canary.sh check      verify canaries, look for ransom notes/extensions, SMB rename/delete bursts
#   canary.sh remove     delete the canary files
#   canary.sh resume     restart file sharing after CANARY_ACTION=stop-sharing fired
#   canary.sh status
R=/opt/barnacle
. $R/lib.sh
C=$QPKG_ROOT/canary; mkdir -p "$C"
MAN=$C/manifest
SHARES=${CANARY_SHARES:-$SCAN_PATHS}
NAMES="!000-canary-do-not-touch.docx zzz-canary-do-not-touch.xlsx"
# ransom notes and encrypted-file extensions of NAS ransomware families (DeadBolt, Qlocker,
# eCh0raix/QNAPCrypt, AgeLocker, Checkmate) plus common generic ones
NOTE_GLOBS='*README_FOR_DECRYPT* !!!_READ_ME* *DECRYPT_INSTRUCTION* *HOW_TO_DECRYPT* *HOW_TO_RECOVER* *RECOVER-FILES* *_readme_.txt !_!_READ_ME*'
EXT_GLOBS='*.deadbolt *.encrypt *.encrypted *.locked *.crypt *.crypted *.age *.checkmate *.qlocker *.cryptolocker'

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
    touch "$C/find.marker"
    echo "canaries: $(wc -l < "$MAN") files in $(echo $SHARES | wc -w) shares"
}

stop_sharing(){
    for s in smb.sh atalk.sh nfs ftp.sh; do [ -x /etc/init.d/$s ] && /etc/init.d/$s stop >/dev/null 2>&1; done
    touch "$C/sharing-stopped"
}

trip(){ # $1 = summary
    first=no; [ -f "$C/tripped" ] || first=yes
    echo "$(date '+%F %T') $1" >> "$C/tripped"
    act=""
    if [ "${CANARY_ACTION:-alert}" = stop-sharing ] && [ ! -f "$C/sharing-stopped" ]; then
        stop_sharing; act=" File sharing (SMB/AFP/NFS/FTP) has been STOPPED; resume with: /opt/barnacle/barnacle.sh canary resume"
    fi
    alert canary "POSSIBLE RANSOMWARE: $1.$act"
}

check(){
    [ -s "$MAN" ] || deploy >/dev/null
    problems=""
    # pre-0.1.3 manifests were "<path> <hash>"; rebuild them quietly
    head -1 "$MAN" | grep -qE '^[0-9a-f]{64} /' || deploy >/dev/null
    while read -r h f; do
        if [ -L "$f" ]; then problems="$problems; replaced by a link: $f"
        elif [ ! -f "$f" ]; then problems="$problems; deleted or renamed: $f"
        elif [ "$(sha256sum "$f" | cut -d' ' -f1)" != "$h" ]; then problems="$problems; modified: $f"
        fi
    done < "$MAN"
    # ransom notes / encrypted extensions created since the last find (every 10 min, all shares)
    if [ "${RANSOM_FIND:-yes}" = yes ] && [ $(( $(now) - $(stat -c %Y "$C/find.marker" 2>/dev/null || echo 0) )) -ge 540 ]; then
        NICE=""; command -v nice >/dev/null 2>&1 && NICE="nice -n 15"
        set -f; expr=""
        for g in $NOTE_GLOBS $EXT_GLOBS; do expr="${expr:+$expr -o }-name $g"; done
        set +f
        hits=""
        for s in $SHARES; do
            d=$(readlink -f "$s") || continue
            # shellcheck disable=SC2086
            # skip QTS's own folders only at the share root (a sub-folder named "@Recycle" is still searched)
            h=$(set -f; $NICE find "$d" \( -path "$d/@Recycle" -o -path "$d/.@__thumb" -o -path "$d/@Recently-Snapshot" \) -prune -o \
                -type f -newer "$C/find.marker" \( $expr \) -print 2>/dev/null | head -20)
            [ -n "$h" ] && hits="$hits $(echo "$h" | head -5 | tr '\n' ' ')"
        done
        touch "$C/find.marker"
        n=$(echo "$hits" | wc -w)
        [ "$n" -gt 0 ] && problems="$problems; ransom note or encrypted-file names appeared:$hits"
    fi
    # SMB/AFP/FTP delete+rename burst per client IP in the last 5 minutes (QTS connection log)
    th=${CONNLOG_BURST_THRESHOLD:-300}
    if [ "$th" -gt 0 ]; then
        cut=$(date -d "@$(( $(now) - 300 ))" '+%F,%T' 2>/dev/null)
        burst=$(conn_log_tool -q -v -s 1 -l 0 -o 5000 2>/dev/null | awk -F, -v c="$cut" -v th="$th" '
            NR>2 && ($3 "," $4) >= c && ($10==1 || $10==8) {n[$6 " (" $5 ")"]++}
            END{for (k in n) if (n[k] >= th) printf "%s: %d deletes/renames in 5 min; ", k, n[k]}')
        [ -n "$burst" ] && problems="$problems; $burst"
    fi
    if [ -n "$problems" ]; then trip "${problems#; }"; heartbeat canary fail "$problems"; return 1; fi
    heartbeat canary ok
    return 0
}

case "$1" in
    deploy) deploy;;
    check) check;;
    remove) while read -r h f; do case $f in /share/*) rm -f -- "$f";; esac; done < "$MAN" 2>/dev/null; rm -f "$MAN"; echo removed;;
    resume) for s in smb.sh atalk.sh nfs ftp.sh; do [ -x /etc/init.d/$s ] && /etc/init.d/$s start >/dev/null 2>&1; done
            rm -f "$C/sharing-stopped"; mv "$C/tripped" "$C/tripped.$(date +%Y%m%d%H%M%S)" 2>/dev/null; deploy; alert service "file sharing resumed, canaries re-armed";;
    rearm) mv "$C/tripped" "$C/tripped.$(date +%Y%m%d%H%M%S)" 2>/dev/null; rm -f "$MAN"; deploy;;
    status) [ -f "$C/tripped" ] && { echo "TRIPPED:"; tail -5 "$C/tripped"; } || echo "armed"; [ -s "$MAN" ] && wc -l < "$MAN" | sed 's/$/ canary files/';;
    *) echo "Usage: $0 {deploy|check|remove|resume|rearm|status}"; exit 1;;
esac
