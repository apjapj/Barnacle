#!/bin/sh
# Notification channels: ntfy, Mattermost, e-mail (SMTP), Home Assistant (webhook, REST state,
# MQTT) and a generic JSON webhook. Configured in etc/notify.conf.
#   notify.sh send <level> <category> <message>
#   notify.sh test [channel]        send a test message to every enabled channel (or one)
#   notify.sh digest [daily|weekly] send the summary of recent events
#   notify.sh flush                 send messages held during quiet hours (digest does this too)
R=${BARNACLE_DIR:-/opt/barnacle}   # BARNACLE_DIR is for the tests only
. $R/lib.sh
RUN=$QPKG_ROOT/run/notify; mkdir -p "$RUN"
HOST=$(hostname)
CURL="$R/bin/curl -sS -m 30 --retry 2 -o /dev/null -w %{http_code}"

min_ok(){ # channel min level vs this level
    [ "$(level_num "$LEVEL")" -ge "$(level_num "${1:-warning}")" ]
}
icon(){ case $LEVEL in critical) echo "🚨";; error) echo "⛔";; warning) echo "⚠️";; *) echo "ℹ️";; esac; }
title(){ echo "$HOST: Barnacle $LEVEL ($CAT)"; }

ok_code(){ case $1 in 2??) return 0;; *) echo "$CH failed: HTTP/SMTP code $1" >&2; echo "$(date '+%F %T') notify $CH failed ($1)" >> "$QPKG_ROOT/log/barnacle.log"; return 1;; esac; }

ch_ntfy(){ CH=ntfy
    [ -n "${NTFY_URL:-}" ] && min_ok "$NTFY_MIN_LEVEL" || return 0
    case $LEVEL in critical) p=5;; error) p=4;; warning) p=3;; *) p=2;; esac
    set -- -H "Title: $(title)" -H "Priority: $p" -H "Tags: shield,${CAT}"
    [ -n "${NTFY_CLICK_URL:-}" ] && set -- "$@" -H "Click: $NTFY_CLICK_URL"
    # topic URL and token are secrets: pass them through curl's config on stdin, not argv
    ok_code "$( { curl_cfg url "$NTFY_URL"; [ -n "${NTFY_TOKEN:-}" ] && curl_cfg header "Authorization: Bearer $NTFY_TOKEN"; } | $CURL -K - "$@" --data-raw "$MSG")"
}

ch_mattermost(){ CH=mattermost
    [ -n "${MATTERMOST_WEBHOOK:-}" ] && min_ok "$MATTERMOST_MIN_LEVEL" || return 0
    case $LEVEL in critical|error) col="#d00000";; warning) col="#e8a400";; *) col="#2a7ab0";; esac
    t=$(title | json_escape); m=$(printf "%s" "$MSG" | json_escape)
    extra=""; [ -n "${MATTERMOST_CHANNEL:-}" ] && extra="\"channel\":\"$MATTERMOST_CHANNEL\","
    [ -n "${MATTERMOST_USERNAME:-}" ] && extra="$extra\"username\":\"$MATTERMOST_USERNAME\","
    body="{${extra}\"attachments\":[{\"fallback\":\"$t: $m\",\"color\":\"$col\",\"title\":\"$(icon) $t\",\"text\":\"$m\"}]}"
    ok_code "$(curl_cfg url "$MATTERMOST_WEBHOOK" | $CURL -K - -H 'Content-Type: application/json' --data-raw "$body")"
}

ch_email(){ CH=email
    [ -n "${EMAIL_SMTP_URL:-}" ] && [ -n "${EMAIL_TO:-}" ] && min_ok "$EMAIL_MIN_LEVEL" || return 0
    f=$RUN/mail.$$
    {
        echo "From: ${EMAIL_FROM:-barnacle@$HOST}"
        echo "To: $EMAIL_TO"
        echo "Subject: [$HOST] $(title | sed "s/^$HOST: //")"
        echo "Date: $(date -R 2>/dev/null || date)"
        echo "Content-Type: text/plain; charset=utf-8"
        echo
        printf "%s\n\n-- \nBarnacle on %s, %s\n" "$MSG" "$HOST" "$(date '+%F %T')"
    } > "$f"
    set -- --mail-from "${EMAIL_FROM:-barnacle@$HOST}"
    for r in $(echo "$EMAIL_TO" | tr ',' ' '); do set -- "$@" --mail-rcpt "$r"; done
    # smtps:// is TLS from the start; for smtp:// require STARTTLS unless EMAIL_STARTTLS=no
    [ "${EMAIL_STARTTLS:-yes}" = no ] || set -- "$@" --ssl-reqd
    code=$( { curl_cfg url "$EMAIL_SMTP_URL"; [ -n "${EMAIL_USER:-}" ] && curl_cfg user "$EMAIL_USER:$EMAIL_PASS"; } \
            | $R/bin/curl -K - -sS -m 60 -w '%{response_code}' -o /dev/null "$@" -T "$f" 2>>"$QPKG_ROOT/log/barnacle.log")
    rm -f "$f"; ok_code "$code"
}

ch_homeassistant(){ CH=homeassistant
    min_ok "${HA_MIN_LEVEL:-info}" || return 0
    m=$(printf "%s" "$MSG" | json_escape)
    body="{\"host\":\"$HOST\",\"level\":\"$LEVEL\",\"category\":\"$CAT\",\"message\":\"$m\",\"time\":\"$(date '+%FT%T%z')\"}"
    if [ -n "${HA_WEBHOOK_URL:-}" ]; then
        ok_code "$(curl_cfg url "$HA_WEBHOOK_URL" | $CURL -K - -H 'Content-Type: application/json' --data-raw "$body")"
    fi
    if [ -n "${HA_MQTT_URL:-}" ]; then   # e.g. mqtt://ha.example.com:1883/barnacle/mynas/event
        { curl_cfg url "$HA_MQTT_URL"; [ -n "${HA_MQTT_USER:-}" ] && curl_cfg user "$HA_MQTT_USER:$HA_MQTT_PASS"; } \
            | $R/bin/curl -K - -sS -m 15 --data-raw "$body" >/dev/null 2>&1 || echo "$(date '+%F %T') notify mqtt failed" >> "$QPKG_ROOT/log/barnacle.log"
    fi
    return 0
}

ch_webhook(){ CH=webhook
    [ -n "${WEBHOOK_URL:-}" ] && min_ok "$WEBHOOK_MIN_LEVEL" || return 0
    m=$(printf "%s" "$MSG" | json_escape)
    body="{\"host\":\"$HOST\",\"level\":\"$LEVEL\",\"category\":\"$CAT\",\"message\":\"$m\",\"time\":\"$(date '+%FT%T%z')\"}"
    ok_code "$( { curl_cfg url "$WEBHOOK_URL"; [ -n "${WEBHOOK_AUTH_HEADER:-}" ] && curl_cfg header "$WEBHOOK_AUTH_HEADER"; } \
              | $CURL -K - -H 'Content-Type: application/json' --data-raw "$body")"
}

CHANNELS="ntfy mattermost email homeassistant webhook"

in_quiet_hours(){
    [ -n "${NOTIFY_QUIET_HOURS:-}" ] || return 1
    from=$(echo "$NOTIFY_QUIET_HOURS" | cut -d- -f1 | tr -d :); to=$(echo "$NOTIFY_QUIET_HOURS" | cut -d- -f2 | tr -d :)
    n=$(date +%H%M)
    if [ "$from" -le "$to" ]; then [ "$n" -ge "$from" ] && [ "$n" -lt "$to" ]
    else [ "$n" -ge "$from" ] || [ "$n" -lt "$to" ]; fi
}

deduped(){ # same category+message (digits ignored) within NOTIFY_DEDUP_MINUTES -> suppressed
    k=$(printf "%s %s" "$CAT" "$MSG" | sed 's/[0-9]//g' | md5sum | cut -c1-16)
    f=$RUN/dedup.$k
    if [ -f "$f" ] && [ $(( $(now) - $(cat "$f") )) -lt $(( ${NOTIFY_DEDUP_MINUTES:-60} * 60 )) ]; then
        echo $(( $(cat "$RUN/dedup.$k.count" 2>/dev/null || echo 0) + 1 )) > "$RUN/dedup.$k.count"; return 0
    fi
    now > "$f"; rm -f "$RUN/dedup.$k.count"; return 1
}

send(){
    LEVEL=$1; CAT=$2; shift 2; MSG=$*
    [ "$(level_num "$LEVEL")" -ge 3 ] || {
        deduped && return 0
        if in_quiet_hours && [ "$(level_num "$LEVEL")" -lt "$(level_num "${NOTIFY_QUIET_MIN_LEVEL:-error}")" ]; then
            echo "$(date '+%F %T')|$LEVEL|$CAT|$MSG" >> "$RUN/held"; return 0
        fi
    }
    only=${ONLY_CHANNEL:-}
    for c in $CHANNELS; do [ -z "$only" ] || [ "$only" = "$c" ] || continue; ch_$c; done
}

digest(){
    kind=${1:-daily}; mark=$RUN/digest.last
    since=$(cat "$mark" 2>/dev/null || date -d "@$(( $(now) - 86400 ))" '+%F %T' 2>/dev/null)
    log=$QPKG_ROOT/log/barnacle.log
    events=$(awk -v s="$since" 'substr($0,1,19) > s' "$log" 2>/dev/null)
    count(){ echo "$events" | grep -c "\[$1/" ; }
    body="Summary since $since

Infections:        $(count virus)
Ransomware alerts: $(( $(count canary) + $(count ransomware) ))
Integrity changes: $(count integrity)
Suspicious procs:  $(count process)
Update failures:   $(count update-failed)
Scans:             $(echo "$events" | grep -c '\[scan/.*finished')

$(sh $R/health.sh summary 2>/dev/null)

Warnings and errors:
$(echo "$events" | grep -E '/(warning|error|critical)\]' | tail -40 | cut -c1-300)"
    [ -s "$RUN/held" ] && body="$body

Held during quiet hours:
$(cut -d'|' -f1,3,4 "$RUN/held" | tail -40)"
    rm -f "$RUN/held"
    date '+%F %T' > "$mark"
    LEVEL=info; CAT=digest; MSG=$body
    for c in ${DIGEST_CHANNELS:-email}; do
        case $c in ntfy) NTFY_MIN_LEVEL=info;; mattermost) MATTERMOST_MIN_LEVEL=info;; email) EMAIL_MIN_LEVEL=info;; homeassistant) HA_MIN_LEVEL=info;; webhook) WEBHOOK_MIN_LEVEL=info;; esac
        ch_$c
    done
}

case "$1" in
    send) shift; send "$@";;
    test) ONLY_CHANNEL=${2:-}; NTFY_MIN_LEVEL=info MATTERMOST_MIN_LEVEL=info EMAIL_MIN_LEVEL=info HA_MIN_LEVEL=info WEBHOOK_MIN_LEVEL=info
          NOTIFY_DEDUP_MINUTES=0 NOTIFY_QUIET_HOURS="" send info test "Test message from Barnacle on $HOST at $(date '+%F %T')"; echo "sent (see log/barnacle.log for failures)";;
    digest) digest "${2:-daily}";;
    flush) [ -s "$RUN/held" ] && digest held;;
    *) echo "Usage: $0 {send level category msg|test [channel]|digest [daily|weekly]|flush}"; exit 1;;
esac
