# canary.sh: delete/rename bursts per client, trusted clients and snooze

connlog(){ # connlog <ip> <host> <count> [action 1=delete 8=rename] -> appends to $FAKE_CONNLOG
    d=$(date '+%F'); t=$(date '+%T')
    awk -v n="$3" -v d="$d" -v t="$t" -v ip="$1" -v h="$2" -v a="${4:-1}" \
        'BEGIN{for(i=0;i<n;i++) print "x,x," d "," t "," h "," ip ",u,smb,/share/f" i "," a}' >> "$FAKE_CONNLOG"
}
canary_setup(){
    setup; mkdir -p "$W/share"
    printf 'SCAN_PATHS="%s"\nRANSOM_FIND=no\nCONNLOG_BURST_THRESHOLD=300\n' "$W/share" > "$W/etc/barnacle.conf"
    export FAKE_CONNLOG="$W/connlog"; printf 'header\nheader\n' > "$FAKE_CONNLOG"
    "$BARNACLE_DIR/canary.sh" deploy >/dev/null 2>&1
}

CUR="canary untrusted burst"; canary_setup
connlog 192.0.2.10 pc1 400
"$BARNACLE_DIR/canary.sh" check >/dev/null
has "$(cat "$W/canary/tripped" 2>/dev/null)" "192.0.2.10 (pc1): 400 deletes/renames in 5 min" "burst recorded"
has "$(alerts)" "canary snooze 120" "alert explains the snooze"
teardown

CUR="canary below threshold"; canary_setup
connlog 192.0.2.10 pc1 299
"$BARNACLE_DIR/canary.sh" check >/dev/null
eq "$(cat "$W/canary/tripped" 2>/dev/null)" "" "299 operations do not trip"
teardown

CUR="canary trusted client alone"; canary_setup
echo 'CONNLOG_TRUSTED_CLIENTS="192.0.2.10"' >> "$W/etc/barnacle.conf"
connlog 192.0.2.10 pc1 400
"$BARNACLE_DIR/canary.sh" check >/dev/null
eq "$(cat "$W/canary/tripped" 2>/dev/null)" "" "trusted burst alone does not trip"
has "$(cat "$W/canary/trusted-bursts" 2>/dev/null)" "192.0.2.10 (pc1): 400" "trusted burst logged"
teardown

CUR="canary trusted client with an untrusted one"; canary_setup
echo 'CONNLOG_TRUSTED_CLIENTS="192.0.2.10"' >> "$W/etc/barnacle.conf"
connlog 192.0.2.10 pc1 400; connlog 192.0.2.66 pc2 350 8
"$BARNACLE_DIR/canary.sh" check >/dev/null
tr=$(cat "$W/canary/tripped" 2>/dev/null)
has "$tr" "192.0.2.66 (pc2): 350" "untrusted burst trips"
has "$tr" "192.0.2.10 (pc1): 400 deletes/renames in 5 min (trusted client)" "trusted burst included with other evidence"
teardown

CUR="canary snooze"; canary_setup
"$BARNACLE_DIR/canary.sh" snooze 30 >/dev/null
connlog 192.0.2.10 pc1 400
"$BARNACLE_DIR/canary.sh" check >/dev/null
eq "$(cat "$W/canary/tripped" 2>/dev/null)" "" "snoozed burst does not trip"
teardown
