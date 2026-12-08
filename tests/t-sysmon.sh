# sysmon.sh: QTS system temperature and fans (getsysinfo)

CUR="sysmon healthy"; setup
export FAKE_SYSTMP=39 FAKE_CPUTMP=46 FAKE_FANS="6382 6550 6550"
"$BARNACLE_DIR/sysmon.sh" check
v=$("$BARNACLE_DIR/sysmon.sh" vars)
has "$v" "sys_state=ok" "state"
has "$v" "sys_systemp=39" "system temperature parsed from '39 C/102 F'"
has "$v" "sys_fans=3" "fan count"
has "$v" "sys_fan_min_rpm=6382" "slowest fan"
eq "$(alerts)" "" "no alerts"
eq "$(grep -c . "$W/run/sys/temps")" 2 "temperature history"
eq "$(grep -c . "$W/run/sys/fans")" 3 "fan history"
eq "$("$BARNACLE_DIR/sysmon.sh" svg 1 fan Fans | grep -o '<polyline' | wc -l | tr -d ' ')" 3 "fan chart has 3 lines"
teardown

CUR="sysmon fan stops"; setup
export FAKE_SYSTMP=39 FAKE_CPUTMP=46 FAKE_FANS="6382 0 6550"
"$BARNACLE_DIR/sysmon.sh" check
eq "$(alerts)" "" "one low reading does not alert"
"$BARNACLE_DIR/sysmon.sh" check; "$BARNACLE_DIR/sysmon.sh" check
eq "$(alerts | grep -c '\[fan/error\] System fan 2 runs at 0 RPM')" 1 "fan alert once after two readings"
has "$("$BARNACLE_DIR/sysmon.sh" vars)" "sys_state=fan" "state fan"
has "$("$BARNACLE_DIR/sysmon.sh" status)" "STOPPED/FAILING" "status marks the fan"
export FAKE_FANS="6382 6400 6550"
"$BARNACLE_DIR/sysmon.sh" check
has "$(alerts)" "[fan-ok/info] System fan 2 is running again (6400 RPM)" "fan recovered"
has "$("$BARNACLE_DIR/sysmon.sh" vars)" "sys_state=ok" "state ok again"
teardown

CUR="sysmon too hot, hysteresis"; setup
export FAKE_SYSTMP=58 FAKE_CPUTMP=46 FAKE_FANS="6382"
"$BARNACLE_DIR/sysmon.sh" check
has "$(alerts)" "[sys-temp/warning] System temperature is 58 C (limit 55 C)" "hot alert"
has "$("$BARNACLE_DIR/sysmon.sh" vars)" "sys_state=hot" "state hot"
export FAKE_SYSTMP=54; "$BARNACLE_DIR/sysmon.sh" check
hasnt "$(alerts)" "back to" "54 C is not yet back to normal (needs 52)"
export FAKE_SYSTMP=52; "$BARNACLE_DIR/sysmon.sh" check
has "$(alerts)" "[sys-temp-ok/info] System temperature back to 52 C" "back to normal"
teardown

CUR="sysmon CPU limit from config"; setup
printf 'CPU_TEMP_MAX=60\n' > "$W/etc/barnacle.conf"
export FAKE_SYSTMP=40 FAKE_CPUTMP=65 FAKE_FANS="6000"
"$BARNACLE_DIR/sysmon.sh" check
has "$(alerts)" "CPU temperature is 65 C (limit 60 C)" "CPU_TEMP_MAX honoured"
teardown

CUR="backup check switched off"; setup
printf 'BACKUP_SCHEDULE=""\n' > "$W/etc/barnacle.conf"
has "$("$BARNACLE_DIR/backup.sh" vars)" "backup_state=off" "BACKUP_SCHEDULE empty -> off"
printf '' > "$W/etc/barnacle.conf"
has "$("$BARNACLE_DIR/backup.sh" vars)" "backup_state=none" "unset -> normal (none without HBS)"
teardown
