set -eu
p=research/work-items/RE-005-node115-event-context-id
s=src/node115-event-context-id
w=$1
n=artifacts/node/115/hl-node
mkdir -p "$w"
rustc -V
sha256sum "$n" "$s"/ledger_{record,capture,append}.rs "$s/tests/ledger_capture_115.rs"
bash "$p/record-callers/build.sh" "$w"
python3 "$p/record-callers/check.py" "$w" > "$w/callers"
cmp "$w/callers" "$p/record-callers/raw.log"
bash "$p/record-send/replay.sh" "$w/send" > "$w/send.log"
cmp "$w/send.log" "$p/record-send/offline.log"
sha256sum "$p/record-callers/raw.log" "$p/record-send/offline.log"
for a in 51fbe10 51fc5d0 51fc750; do
    objdump -wd -Mintel --start-address=0x$a --stop-address=$((0x$a+190)) "$n" |
        grep -E 'cmp |call |0x798|je |jne |jae |jb |movabs'
done
objdump -wd -Mintel --start-address=0x51ca4e0 --stop-address=0x51ca572 "$n"
dd if="$n" of="$w/scales" bs=8 skip=$((0x7cab68/8)) count=256 status=none
cp "$s"/ledger_{record,capture,append}.rs "$w/"
# Substitute the owned append for the projection alone. Preserve the typed oracle.
sed '/^#\[path = /d; s/mod ledger_record;/mod ledger_capture;/; s/use ledger_record::{write_record,/use ledger_capture::{capture,/;
 /let mut count = 0;/a\    let mut rows = Vec::new();
 /let mut out = /d
 s/write_record(0, input, \&bytes, \&tokens, \&mut out)/capture(Some(\&mut rows), input, \&bytes, \&tokens, || [0xee;12], 0xdd)/
 s/assert_eq!(out, expected);/assert_eq!(rows.len(), count+1); assert_eq!(rows[count].0, expected);/'  "$p/record-projection/compare.rs" > "$w/capture.rs"
run_probe() {
    rustc --edition 2021 -O "$w/capture.rs" -L "$w" --extern linked="$w/liblinked.rlib" -o "$w/capture"
    "$w/capture" "$w/scales"
}
run_probe
sed -i '/ledger_append::append/i\        record.0[232..244].copy_from_slice(\&_first);' "$w/ledger_capture.rs"
ulimit -c 0
if run_probe >"$w/negative" 2>&1; then exit 1; fi
grep 'assertion .* failed' "$w/negative"
echo 'PASS substituting sample for context timestamp rejected'
for profile in dev release; do
    cargo test --locked --offline --manifest-path "$s/Cargo.toml" --target-dir "$w/tests" --profile "$profile" > "$w/$profile"
    echo "$profile"
    grep -E '^(test (sample_order|clock_failure)|test result)' "$w/$profile" | sed 's/ finished in .*//'
done
