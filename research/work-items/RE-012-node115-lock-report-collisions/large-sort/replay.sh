set -euo pipefail
export LC_ALL=C RUSTUP_TOOLCHAIN=1.95.0
p=$(dirname "$0")
w=work/lock-large-sort
mkdir -p "$w"
echo "RE-012 #3911 bash $0"
sha256sum artifacts/node/115/hl-node "$p/trace.py" "$p/ties.rs"
rustc --version
echo 'Before'
grep -F 'Tie stability across all its helpers remains open.' "$p/../README.md"
python3 "$p/trace.py" > "$w/trace.log"
if python3 -O "$p/trace.py" > "$w/optimized.log" 2>&1; then exit 1; fi
grep -Fx 'refusing optimized Python (-O/-OO)' "$w/optimized.log"
for mode in front back scatter after; do
    case "$mode" in
        front) edit='s/if less(r\[0\], l\[0\])/if !less(l[0], r[0])/' ;;
        back) edit='s/if less(\*r.back().unwrap(), \*l.back().unwrap())/if !less(*l.back().unwrap(), *r.back().unwrap())/' ;;
        scatter) edit='/tmp\[lo..\].reverse();/d' ;;
        after) edit='' ;;
    esac
    sed "$edit" "$p/ties.rs" > "$w/$mode.rs"
    rustc --edition 2021 -O --test "$w/$mode.rs" -o "$w/$mode"
    echo "$mode"
    status=0
    "$w/$mode" --test-threads=1 --nocapture > "$w/$mode.log" 2>&1 || status=$?
    if [[ $mode == after ]]; then
        sed '${/^$/d;}' "$w/$mode.log"
        test "$status" = 0
        grep -q '4 passed' "$w/$mode.log"
    else
        test "$status" = 101
        grep -E "^[ ]{4}[a-z_]+$|^test result:" "$w/$mode.log"
    fi
done
