set -euo pipefail
q=$(dirname "$0")
bash "$q/../spot-dispatch/replay.sh" "$1" > "$1.base"
head -3 "$1.base"
sha256sum "$q/check.py" "$q/../spot-dispatch/replay.sh" "$q/../spot-dispatch/probe.rs" tools/re007_oracle_sum_115.py
# Reuse the exact dispatch workload with the fixture's remaining logical rows.
sed '/let mut events = vec!\[\];/i\
        let filler = u64::from_le_bytes([0x5a; 8]);\
        for key in 1000..1000 + (28 - series.by_token.len() as u64) {\
            series.by_token.insert(key, filler);\
        }\
        for key in 1000..1000 + (28 - series.sides.len() as u64) {\
            series.sides.insert(key, [filler; 2]);\
        }\
        assert_eq!((series.by_token.len(), series.sides.len()), (28, 28));
' "$q/../spot-dispatch/probe.rs" | sed "s|../queued-events/probe.rs|../../$q/../queued-events/probe.rs|" > "$1/multi.rs"
rustc --edition=2024 --remap-path-prefix="$1=fixture" --crate-name multi -O --extern node115_oracle_nested_keys="$1/libkeys.rlib" -o "$1/multi" "$1/multi.rs"
sha256sum "$1/multi.rs" "$1/multi" | cut -d' ' -f1
diff <("$1/probe") <("$1/multi")
python3 -B "$q/check.py" "$1/multi"
