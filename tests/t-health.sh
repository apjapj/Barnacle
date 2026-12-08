# health.sh vars: the sanitizer keeps only safe values (they end up in HTML, JSON and metrics)

CUR="health vars sanitizer"; setup
# feed the sanitizer directly with a fake set of raw values
out=$(printf '%s\n' 'ups_state=battery' 'backup_state=error<script>' 'disks_total=5' 'disks_ok=5x' 'raid_degraded=-1' 'evil key=1' 'ups_state=ok' \
    | "$BARNACLE_DIR/health.sh" sanitize)
has "$out" "ups_state=battery" "ups_state kept as text"
has "$out" "backup_state=" "backup_state present"
hasnt "$out" "<script>" "unsafe characters removed"
has "$out" "disks_total=5" "number kept"
has "$out" "disks_ok=0" "non-number becomes 0"
has "$out" "raid_degraded=-1" "negative number kept"
hasnt "$out" "ups_state=ok" "first value of a key wins"
teardown
