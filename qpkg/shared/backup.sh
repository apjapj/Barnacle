#!/bin/sh
# Backup freshness. A backup that silently stopped is the one you find out about after the
# ransomware. Reads QNAP Hybrid Backup Sync (HBS 3): its jobs and their run history.
#   backup.sh check     read the jobs, alert on problems (BACKUP_SCHEDULE, daily)
#   backup.sh status    readable report
#   backup.sh vars      key=value summary for health.sh
#
# Findings (alerted when the set changes, and again weekly while it lasts):
#   error    HBS is stopped while it has scheduled jobs; a scheduled job has not finished
#            successfully for too long (daily jobs: BACKUP_MAX_AGE_DAYS, default 3; weekly: 15 days;
#            monthly: 63 days); a scheduled job never ran
#   warning  the last run of a job (in the last 30 days) failed or reported errors
# Only names, schedules and results are read, from a copy of HBS's databases: never passwords or
# cloud credentials, and HBS's own files are never written. Continuous (sync) and manual jobs are
# listed but have no age limit. Jobs that HBS shows as disabled are skipped.
R=${BARNACLE_DIR:-/opt/barnacle}   # BARNACLE_DIR is for the tests only
. $R/lib.sh
B=$QPKG_ROOT/run/backup; mkdir -p "$B"; chmod 700 "$B"

hbs_path(){ getcfg HybridBackup Install_Path -f /etc/config/qpkg.conf 2>/dev/null; }
hbs_enabled(){ [ "$(getcfg HybridBackup Enable -f /etc/config/qpkg.conf 2>/dev/null)" = TRUE ]; }

# HBS's databases -> $B/jobs: id|name|schedule|period_days|enabled|source|target|last_start|last_stop|last_status|last_errors|last_ok
read_hbs(){
    H=$(hbs_path); [ -n "$H" ] && [ -d "$H" ] || return 2
    py=$H/python/bin/python; cc=$H/CloudConnector3
    [ -x "$py" ] && [ -f "$cc/config.db" ] || return 1
    t=$B/tmp.$$; mkdir -p "$t"; chmod 700 "$t"
    cp "$cc/config.db" "$t/c.db" 2>/dev/null; cp "$cc/job_history.db" "$t/h.db" 2>/dev/null
    "$py" - "$t/c.db" "$t/h.db" > "$B/jobs.new" 2>"$B/read.err" <<'PY'
import sqlite3, json, sys, os
def clean(s):
    s = u"%s" % (s,)
    return "".join(ch if ch.isprintable() and ch != "|" else "?" for ch in s)[:120]
jobs = {}
c = sqlite3.connect(sys.argv[1])
for key, val in c.execute("select key, value from jobs"):
    try: j = json.loads(val)
    except Exception: continue
    if j.get("job_type", "backup") not in ("backup", "sync", ""): pass
    sched = j.get("schedule") or []
    kind, cron = "manual", ""
    for s in (sched if isinstance(sched, list) else [sched]):
        if not isinstance(s, dict): continue
        t = s.get("type", "")
        if t == "cron": kind, cron = "cron", s.get("cron_start", ""); break
        if t == "continuous": kind = "continuous"
        elif t and kind == "manual": kind = t
    period = 0
    if kind == "cron":
        f = cron.split()
        if len(f) >= 5:
            period = 1
            if f[4] != "*": period = 7
            if f[2] != "*": period = 31
    src = j.get("backup.source") or j.get("sync.source") or j.get("source") or ""
    if isinstance(src, list): src = ", ".join(str(x) for x in src)
    dst = j.get("remote.root") or j.get("target") or ""
    jobs[key] = [clean(j.get("name", key)), clean(kind + (" " + cron if cron else "")), str(period),
                 "1" if j.get("enable", True) else "0", clean(src), clean(dst), "0", "0", "", "", "0"]
if len(sys.argv) > 2 and os.path.exists(sys.argv[2]):
    h = sqlite3.connect(sys.argv[2])
    try:
        for jid, d in h.execute("select job_id, detail from job_history order by rowid"):
            if jid not in jobs: continue
            try: d = json.loads(d)
            except Exception: continue
            st, sp = int(d.get("start_time") or 0), int(d.get("stop_time") or 0)
            status, errs = clean(d.get("status", "")), int(d.get("error_count") or 0)
            r = jobs[jid]
            if st >= int(r[6]):
                r[6], r[7], r[8], r[9] = str(st), str(sp), status, str(errs)
            if status == "Finished" and errs == 0 and sp > int(r[10]): r[10] = str(sp)
    except sqlite3.Error: pass
for k, r in sorted(jobs.items(), key=lambda x: x[1][0].lower()):
    print("|".join([clean(k)] + r))
PY
    rc=$?
    rm -rf "$t"
    [ $rc -eq 0 ] || { rm -f "$B/jobs.new"; return 1; }
    mv "$B/jobs.new" "$B/jobs"
}

days(){ [ "${1:-0}" -gt 0 ] 2>/dev/null && echo $(( ( $(now) - $1 ) / 86400 )) || echo never; }

check(){
    read_hbs; rc=$?
    : > "$B/findings.new"
    if [ $rc -eq 2 ]; then echo none > "$B/source"; rm -f "$B/jobs"
    elif [ $rc -ne 0 ]; then echo unreadable > "$B/source"
        echo "unreadable|warning|Hybrid Backup Sync is installed but its job list could not be read (a newer HBS version?); backups are not checked" >> "$B/findings.new"
    else
        echo hbs > "$B/source"
        sched=$(awk -F'|' '$5==1 && $4>0' "$B/jobs" | wc -l)
        cont=$(awk -F'|' '$5==1 && $3=="continuous"' "$B/jobs" | wc -l)
        if ! hbs_enabled && [ $(( sched + cont )) -gt 0 ]; then
            echo "hbs-stopped|error|Hybrid Backup Sync is stopped in App Center, so its $sched scheduled backup job(s)$( [ "$cont" -gt 0 ] && echo " and $cont continuous sync job(s)") do not run. Start it in App Center." >> "$B/findings.new"
        fi
        min=${BACKUP_MAX_AGE_DAYS:-3}
        while IFS='|' read -r id name sc per en src dst ls lp lst ler lok; do
            [ "$en" = 1 ] || continue
            if [ "$per" -gt 0 ]; then
                lim=$(( per * 2 + 1 )); [ "$per" = 1 ] && lim=$min
                if [ "${lok:-0}" -eq 0 ]; then
                    echo "stale-$id|error|backup job \"$name\" ($sc) has never finished successfully" >> "$B/findings.new"
                elif [ $(( $(now) - lok )) -gt $(( lim * 86400 )) ]; then
                    echo "stale-$id|error|backup job \"$name\" ($sc) last finished successfully $(days "$lok") days ago ($(date -d "@$lok" '+%F')); limit $lim days" >> "$B/findings.new"
                fi
            fi
            # a failed or erroring run in the last 30 days (a run you stopped yourself is not a failure)
            case $lst in ''|Finished|Running|Stopped) bad=$( [ "${ler:-0}" -gt 0 ] && [ "$lst" != Running ] && echo 1);; *) bad=1;; esac
            if [ -n "$bad" ] && [ $(( $(now) - ${ls:-0} )) -lt 2592000 ]; then
                echo "failed-$id|warning|last run of backup job \"$name\" on $(date -d "@${ls:-0}" '+%F %H:%M'): $lst, ${ler:-0} error(s)" >> "$B/findings.new"
            fi
        done < "$B/jobs"
    fi
    mv "$B/findings.new" "$B/findings"
    now > "$B/last"
    # alert when the set of findings changes, and weekly while there are any
    key=$(cut -d'|' -f1 "$B/findings" | md5sum | cut -c1-16)
    lk=$(cat "$B/alert.key" 2>/dev/null); la=$(cat "$B/alert.time" 2>/dev/null || echo 0)
    if [ -s "$B/findings" ]; then
        if [ "$key" != "$lk" ] || [ $(( $(now) - la )) -gt 604800 ]; then
            if grep -q '|error|' "$B/findings"; then cat=backup; else cat=backup-warning; fi
            alert $cat "Backups: $(cut -d'|' -f3 "$B/findings" | head -5 | tr '\n' ';' | sed 's/;$//; s/;/; /g')"
            echo "$key" > "$B/alert.key"; now > "$B/alert.time"
        fi
    else
        [ -n "$lk" ] && [ "$lk" != "$key" ] && alert backup-ok "Backups: all scheduled backup jobs are up to date again"
        echo "$key" > "$B/alert.key"
    fi
    heartbeat backup ok
}

state(){ # ok | warning | error | none | unreadable
    s=$(cat "$B/source" 2>/dev/null)
    case $s in none|'') echo none; return;; unreadable) echo unreadable; return;; esac
    if grep -q '|error|' "$B/findings" 2>/dev/null; then echo error
    elif [ -s "$B/findings" ]; then echo warning; else echo ok; fi
}

vars(){
    # BACKUP_SCHEDULE="" in barnacle.conf: the check is off on purpose (no row, no metrics)
    if [ -z "${BACKUP_SCHEDULE-on}" ]; then echo "backup_state=off"; return 0; fi
    echo "backup_state=$(state)"
    echo "backup_jobs=$(awk -F'|' '$5==1' "$B/jobs" 2>/dev/null | wc -l)"
    echo "backup_scheduled=$(awk -F'|' '$5==1 && $4>0' "$B/jobs" 2>/dev/null | wc -l)"
    echo "backup_findings=$(grep -c . "$B/findings" 2>/dev/null || echo 0)"
    # newest successful run among scheduled jobs, and the oldest "last success" (the one that lags)
    echo "backup_last_ok=$(awk -F'|' '$5==1 && $4>0 && $12>m {m=$12} END{print m+0}' "$B/jobs" 2>/dev/null)"
    echo "backup_oldest_ok=$(awk -F'|' '$5==1 && $4>0 {if (o=="" || $12<o) o=$12} END{print o+0}' "$B/jobs" 2>/dev/null)"
    echo "backup_hbs_running=$(hbs_enabled && echo 1 || echo 0)"
    echo "backup_last=$(cat "$B/last" 2>/dev/null || echo 0)"
}

status(){
    case $(cat "$B/source" 2>/dev/null) in
        none|'') echo "No backup app found (checked: Hybrid Backup Sync). Keep an offline copy of what matters."; return 0;;
        unreadable) echo "Hybrid Backup Sync is installed, but its jobs could not be read:"; head -3 "$B/read.err" 2>/dev/null; return 0;;
    esac
    echo "Hybrid Backup Sync: $(hbs_enabled && echo running || echo STOPPED in App Center)"
    echo
    printf '%-28s %-22s %-10s %-17s %s\n' job schedule "last good" "last run" "source -> target"
    while IFS='|' read -r id name sc per en src dst ls lp lst ler lok; do
        [ "$en" = 1 ] || { name="$name (disabled)"; }
        lg=never; [ "${lok:-0}" -gt 0 ] && lg="$(days "$lok") d ago"
        lr=never; [ "${ls:-0}" -gt 0 ] && lr="$(date -d "@$ls" '+%F') $lst$( [ "${ler:-0}" -gt 0 ] && echo " ${ler}err")"
        printf '%-28s %-22s %-10s %-17s %s\n' "$(echo "$name" | cut -c1-28)" "$sc" "$lg" "$lr" "$src -> $dst"
    done < "$B/jobs"
    if [ -s "$B/findings" ]; then echo; echo "Problems:"; cut -d'|' -f2,3 "$B/findings" | sed 's/^\([a-z]*\)|/- [\1] /'; fi
}

case "$1" in
    check) check;;
    status) [ -f "$B/source" ] || check; status;;
    vars) vars;;
    *) echo "Usage: $0 {check|status|vars}"; exit 1;;
esac
