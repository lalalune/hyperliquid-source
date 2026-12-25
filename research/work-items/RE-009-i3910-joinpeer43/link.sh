#!/usr/bin/env bash
set -euo pipefail
mkdir "$stage/root"
out=""
last=""
for arg in "$@"; do
    if [ "$last" = -o ]; then out=$arg; fi
    case "$arg" in
      *.rayon_user_rows*.rcgu.o) cp "$arg" "$stage/root";;
      -Wl,--gc-sections|-fuse-ld=*|-pie|-Wl,--as-needed) echo "$arg" >>"$stage/flags";;
    esac
    last=$arg
done
test -n "$out"
cc "$@" "$model/adapter.o"
cp "$out" "$stage/ordinary"
if [ "${controls:-}" = yes ];then
    donor=("$model"/baseline-donor/root/*-cgu.0.rcgu.o)
    test "${#donor[@]}" = 1
    # Root two dormant *input* sections in a falsifying link. Neither the
    # Rust objects nor any generated relocation are changed.
    nm -S "$donor" | awk '$3=="t" && $4 ~ /13drop_in_place/ && $4 ~ /10VisitError/ &&
        ($2=="00000000000000a0" || $2=="0000000000000089"){print ".text."$4}' > "$stage/requested"
    test "$(wc -l < "$stage/requested")" = 2
    cc "$@" "$model/adapter.o" "$donor"
    cp "$out" "$stage/unused"
    for mode in plain pin;do
        script="$stage/$mode.ld"
        echo 'SECTIONS { .text : {' > "$script"
        if [ "$mode" = pin ];then
            while read -r sec;do echo "KEEP(*($sec))" >> "$script"; done <"$stage/requested"
        fi
        echo '*(.text .text.*) } } INSERT AFTER .eh_frame;' >> "$script"
        cc "$@" "$model/adapter.o" "$donor" "-Wl,-T,$script"
        cp "$out" "$stage/$mode"
    done
    cp "$stage/ordinary" "$out"
fi
