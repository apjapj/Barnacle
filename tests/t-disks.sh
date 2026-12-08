# diskhealth.sh: physical bays from QTS's enclosure files

CUR="disk bays"; setup
export BARNACLE_ETC=$FIX/etc
b=$("$BARNACLE_DIR/diskhealth.sh" bays)
has "$b" "sda|bay 3" "sda is in bay 3 (kernel order is not bay order)"
has "$b" "sdb|bay 1" "sdb in bay 1"
has "$b" "sdg|expansion 1 bay 2" "expansion unit disk"
teardown
