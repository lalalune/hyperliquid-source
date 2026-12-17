#!/usr/bin/env bash
set -euo pipefail
q=$(dirname "$0")
d=$(dirname "$q")
a=src/node115-assets
mkdir -p work
tmp=$(mktemp -d work/admission.XXXXXXXX)
trap 'rm -rf "$tmp"' EXIT
python3 -B "$q/check_order.py"
python3 -B "$d/tier-native/prove.py" >"$tmp/native"
cmp "$tmp/native" "$d/tier-native/offline.log"
tail -1 "$tmp/native"
python3 -B "$d/perp-notional-gates/prove.py" >"$tmp/gates"
diff -u --label previous --label current "$d/perp-notional-gates/offline.log" "$tmp/gates" || test $? -eq 1
cmp <(sed '/^linked /d;$d' "$tmp/gates") <(sed '/^linked /d;$d' "$d/perp-notional-gates/offline.log")
test "$(tail -1 "$tmp/gates")" = "portable source $(sha256sum "$a/src/perp_notional.rs" | cut -d' ' -f1)"
for mode in debug release; do
    opts=()
    if [[ $mode == release ]]; then opts+=(--release); fi
    echo "cargo test --offline --locked --manifest-path $a/Cargo.toml $mode"
    cargo test --offline --locked --manifest-path "$a/Cargo.toml" "${opts[@]}" -- --test-threads=1 2>&1 |
        sed -E "s|$PWD/||g; s/finished in [0-9.]+s/finished/; /^ +Compiling |^ +Finished /d"
done
echo "RE-004 tier replay passed"
