# ups.sh: states, values for health.sh, and alerts on transitions

CUR="ups replace battery"; setup
export FAKE_UPS_NAME=qnapups FAKE_UPSC=$FIX/ups-ol-rb.txt
"$BARNACLE_DIR/ups.sh" check
v=$("$BARNACLE_DIR/ups.sh" vars)
has "$v" "ups_state=battery" "state"
has "$v" "ups_charge=100" "charge"
has "$v" "ups_input_voltage=236" "voltage is an integer"
has "$v" "ups_replace_battery=1" "replace flag"
has "$(alerts)" "[ups-battery/warning]" "replace-battery alert"
has "$(alerts)" "Replace battery!" "alarm text in alert"
"$BARNACLE_DIR/ups.sh" check
eq "$(alerts | grep -c ups-battery)" 1 "replace-battery alert not repeated within a week"
s=$("$BARNACLE_DIR/ups.sh" status)
hasnt "$s" "installed 2001/09/25" "APC default battery date hidden"
has "$s" "made 2019/04/25" "manufacture date shown"

CUR="ups power cut and return"
export FAKE_UPSC=$FIX/ups-ob.txt
"$BARNACLE_DIR/ups.sh" check
has "$(alerts)" "[ups-power/error] Power cut" "power cut alert"
has "$("$BARNACLE_DIR/ups.sh" vars)" "ups_state=onbattery" "state on battery"
export FAKE_UPSC=$FIX/ups-ol.txt
"$BARNACLE_DIR/ups.sh" check
has "$(alerts)" "[ups-ok/info] Power is back" "power back alert"
has "$("$BARNACLE_DIR/ups.sh" vars)" "ups_state=ok" "state ok"

CUR="ups lost"
export FAKE_UPSC=/nonexistent
"$BARNACLE_DIR/ups.sh" check; "$BARNACLE_DIR/ups.sh" check
eq "$(alerts | grep -c 'stopped answering')" 1 "lost alert once"
has "$("$BARNACLE_DIR/ups.sh" vars)" "ups_state=lost" "state lost"
teardown

CUR="ups none"; setup
"$BARNACLE_DIR/ups.sh" check
has "$("$BARNACLE_DIR/ups.sh" vars)" "ups_state=none" "no UPS"
eq "$(alerts)" "" "no alerts without a UPS"
teardown
