# static checks for traps of QTS 4.x (bash 3.2 as /bin/sh, BusyBox tools)

CUR="lint bash 3.2 case in \$( )"
# bash 3.2 cannot parse "$(case x in a) ...;; esac)": the ) of a pattern ends the $( ).
# Patterns inside $( ) must be written (a) ... ;;
bad=$(grep -nE '\$\(case [^;]* in +[^ (][^)]*\)' "$BARNACLE_DIR"/*.sh "$BARNACLE_DIR"/web/*.cgi "$BARNACLE_DIR"/web/*.sh 2>/dev/null)
eq "$bad" "" "case patterns inside \$( ) need a leading ("

CUR="lint syntax"
for f in "$BARNACLE_DIR"/*.sh "$BARNACLE_DIR"/web/*.cgi "$BARNACLE_DIR"/web/*.sh; do
    sh -n "$f" 2>/dev/null && ok || no "syntax error in ${f##*/}"
done

CUR="lint executable"
for f in "$BARNACLE_DIR"/*.sh "$BARNACLE_DIR"/web/*.cgi; do
    [ -x "$f" ] && ok || no "${f##*/} is not executable in git"
done
