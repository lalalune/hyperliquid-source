set -eu
D=research/work-items/RE-005-node115-event-context-id
W=work/i3914/projection
S=src/node115-event-context-id
echo 'RE-010 #3914 #115'
rustc -V
bash "$D/record-callers/build.sh" "$W"
python3 "$D/record-callers/check.py" "$W" > "$W/raw.log"
cmp "$W/raw.log" "$D/record-callers/raw.log"
sha256sum artifacts/node/115/hl-node "$S/tests/cases.tsv" "$S/ledger_record.rs"
dd if=artifacts/node/115/hl-node of="$W/scales" bs=8 skip=$((0x7cab68/8)) count=256 status=none
rustc --edition 2021 -O "$D/record-projection/compare.rs" -L "$W" --extern linked="$W/liblinked.rlib" -o "$W/compare"
"$W/compare" "$W/scales"
cp "$W/scales" "$W/bad"
printf '\001' | dd of="$W/bad" bs=1 seek=0 conv=notrunc status=none
ulimit -c 0
if "$W/compare" "$W/bad" > "$W/negative" 2>&1; then exit 1; fi
grep -A2 'assertion .* failed' "$W/negative"
echo 'PASS changed first divisor rejected'
for profile in debug release; do
    flags=
    if [ "$profile" = release ]; then flags=--release; fi
    cargo test --offline --locked $flags --manifest-path "$S/Cargo.toml" --target-dir "$W/tests" > "$W/$profile.log"
    echo "$profile"
    grep -E '^(test (disabled|frozen)|test result)' "$W/$profile.log"
done
