# power.sh: Raspberry Pi throttle flags (vcgencmd get_throttled)

CUR="power healthy Pi"; setup
export FAKE_THROTTLED=0x0 FAKE_TEMP=48.3
"$BARNACLE_DIR/power.sh" check
v=$("$BARNACLE_DIR/power.sh" vars)
has "$v" "power_state=ok" "state ok"
has "$v" "power_temp=48" "temperature read"
has "$v" "power_uv_seen=0" "no under-voltage"
eq "$(alerts)" "" "no alerts"
teardown

CUR="power under-voltage now"; setup
export FAKE_THROTTLED=0x50005 FAKE_TEMP=61.0   # weak supply: under-voltage + throttled now and since boot (bits 0,2,16,18)
"$BARNACLE_DIR/power.sh" check
has "$("$BARNACLE_DIR/power.sh" vars)" "power_state=undervoltage" "state"
has "$(alerts)" "[power/error] Under-voltage NOW" "error alert"
has "$(alerts)" "0x50005" "raw flags in alert"
"$BARNACLE_DIR/power.sh" check
eq "$(alerts | grep -c 'Under-voltage NOW')" 1 "not repeated while it lasts"
CUR="power recovers, sticky bit"
export FAKE_THROTTLED=0x50000
"$BARNACLE_DIR/power.sh" check
has "$(alerts)" "[power-ok/info] Power and temperature back to normal" "back to normal"
hasnt "$(alerts)" "happened since the last reboot (not now)" "sticky bit after a live alert is not reported again"
teardown

CUR="power under-voltage since boot only"; setup
export FAKE_THROTTLED=0x50000   # bits 16 and 18: happened, not now (a marginal supply)
"$BARNACLE_DIR/power.sh" check; "$BARNACLE_DIR/power.sh" check
has "$("$BARNACLE_DIR/power.sh" vars)" "power_state=ok" "ok now"
eq "$(alerts | grep -c 'Under-voltage happened since the last reboot')" 1 "warned once per boot"
CUR="power new boot, same sticky bits"
printf 'boot-2\n' > "$BARNACLE_BOOT_ID_FILE"
"$BARNACLE_DIR/power.sh" check
eq "$(alerts | grep -c 'Under-voltage happened since the last reboot')" 2 "warned again after a reboot"
teardown

CUR="power thermal"; setup
export FAKE_THROTTLED=0x8000C FAKE_TEMP=82.5   # soft temp limit + throttled now, temp limit since boot (bits 2,3,19)
"$BARNACLE_DIR/power.sh" check
has "$("$BARNACLE_DIR/power.sh" vars)" "power_state=thermal" "thermal state"
has "$(alerts)" "[power-warning/warning] Thermal limit active" "thermal warning"
has "$(alerts)" "82 C" "temperature in alert"
has "$(alerts)" "throttled since the last reboot without under-voltage, so by heat" "heat throttling reported once"
teardown

CUR="power Pi 5 single digit"; setup
export FAKE_THROTTLED=0x0
"$BARNACLE_DIR/power.sh" check
has "$("$BARNACLE_DIR/power.sh" status)" "get_throttled 0x00000" "padded to 5 digits"
teardown

CUR="power unreadable and absent"; setup
export FAKE_THROTTLED='VCHI initialization failed'
"$BARNACLE_DIR/power.sh" check
has "$("$BARNACLE_DIR/power.sh" vars)" "power_state=unreadable" "error text from vcgencmd"
eq "$(alerts)" "" "no alert when unreadable"
teardown
setup
PATH=$(echo "$PATH" | sed "s|$T/fake-bin:||") BARNACLE_NO_VCGENCMD=1 sh -c '
    mkdir -p "$1/nobin"; for c in sh cat sed mkdir chmod date grep awk printf tr cut head; do p=$(command -v $c) && ln -sf "$p" "$1/nobin/$c"; done
    PATH="$1/nobin" "$2/power.sh" check' _ "$W" "$BARNACLE_DIR"
has "$("$BARNACLE_DIR/power.sh" vars 2>/dev/null)" "power_state=none" "no vcgencmd: none (QNAP, PC)"
teardown
