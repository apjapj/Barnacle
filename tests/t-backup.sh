# backup.sh: Hybrid Backup Sync jobs, overdue and failed runs, stopped app, no secrets read

hbs(){ # hbs <enable TRUE|FALSE> <spec json>
    mkdir -p "$W/hbs"; echo "$2" | python3 "$FIX/make-hbs.py" "$W/hbs"
    export FAKE_CFG_HYBRIDBACKUP_INSTALL_PATH="$W/hbs" FAKE_CFG_HYBRIDBACKUP_ENABLE="$1"
}
N=$(date +%s); D=86400
daily='[{"type": "cron", "cron_start": "0 1 * * *"}]'
weekly='[{"type": "cron", "cron_start": "0 1 * * 6"}]'

CUR="backup stopped app, overdue jobs"; setup
hbs FALSE "[{\"id\": \"a\", \"name\": \"Backup 1\", \"schedule\": $daily, \"runs\": [[$((N-221*D-60)), $((N-221*D)), \"Finished\", 0]]},
            {\"id\": \"b\", \"name\": \"Cloud sync\", \"schedule\": [{\"type\": \"continuous\"}], \"runs\": []},
            {\"id\": \"c\", \"name\": \"Old manual\", \"schedule\": [{\"type\": \"manually\"}], \"runs\": [[$((N-900*D)), $((N-900*D)), \"Stopped\", 0]]}]"
"$BARNACLE_DIR/backup.sh" check
v=$("$BARNACLE_DIR/backup.sh" vars)
has "$v" "backup_state=error" "state"
has "$v" "backup_hbs_running=0" "hbs stopped"
f=$(cat "$W/run/backup/findings")
has "$f" "1 scheduled backup job(s) and 1 continuous sync job(s) do not run" "stopped-app finding counts jobs"
has "$f" "\"Backup 1\" (cron 0 1 * * *) last finished successfully 221 days ago" "overdue daily job"
hasnt "$f" "Old manual" "manual job stopped long ago is not a finding"
has "$(alerts)" "[backup/error]" "error alert"
"$BARNACLE_DIR/backup.sh" check
eq "$(alerts | grep -c '\[backup/')" 1 "same findings not alerted twice"
all="$(cat "$W/run/backup/jobs") $("$BARNACLE_DIR/backup.sh" status)"
hasnt "$all" "MUST-NOT-LEAK" "no passwords or credentials read"
teardown

CUR="backup healthy, then recovered"; setup
hbs TRUE "[{\"id\": \"a\", \"name\": \"Daily\", \"schedule\": $daily, \"runs\": [[$((N-D)), $((N-D+60)), \"Finished\", 0]]},
           {\"id\": \"w\", \"name\": \"Weekly\", \"schedule\": $weekly, \"runs\": [[$((N-10*D)), $((N-10*D+60)), \"Finished\", 0]]}]"
"$BARNACLE_DIR/backup.sh" check
has "$("$BARNACLE_DIR/backup.sh" vars)" "backup_state=ok" "recent runs are ok (weekly job 10 days old)"
eq "$(alerts)" "" "no alert when ok"
teardown

CUR="backup weekly overdue, recent failure"; setup
hbs TRUE "[{\"id\": \"w\", \"name\": \"Weekly\", \"schedule\": $weekly, \"runs\": [[$((N-20*D-60)), $((N-20*D)), \"Finished\", 0]]},
           {\"id\": \"f\", \"name\": \"Flaky\", \"schedule\": $daily, \"runs\": [[$((N-2*D)), $((N-2*D+9)), \"Finished\", 0], [$((N-3600)), $((N-3500)), \"Failed\", 3]]},
           {\"id\": \"o\", \"name\": \"Ancient\", \"schedule\": [{\"type\": \"manually\"}], \"runs\": [[$((N-400*D)), $((N-400*D)), \"Failed\", 1]]}]"
"$BARNACLE_DIR/backup.sh" check
f=$(cat "$W/run/backup/findings")
has "$f" "\"Weekly\" (cron 0 1 * * 6) last finished successfully 20 days ago" "weekly job overdue after 15 days"
has "$f" "failed-f|warning|" "recent failure is a warning"
hasnt "$f" "stale-f" "job with a success 2 days ago is not overdue"
hasnt "$f" "Ancient" "failures older than 30 days ignored"
teardown

CUR="backup no app"; setup
"$BARNACLE_DIR/backup.sh" check
has "$("$BARNACLE_DIR/backup.sh" vars)" "backup_state=none" "no HBS"
eq "$(alerts)" "" "no alert without HBS"
teardown
