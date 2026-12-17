#!/bin/bash
set -eu -o pipefail
p=$(dirname "$0")
s=src/node115-funding-read-reset
t=artifacts/node/115/hl-node
w=work/i3919/descent
mkdir -p "$w"
sha256sum "$t" "$s"/{lib.rs,producer.rs,Cargo.lock} src/node115-funding-rate/lib.rs
rustc -V
python3 -V
objdump --version | head -1
readelf -wf "$t" | grep -E 'pc=000000000(2bdf8f0|2dc13a0|5962380|44d8590)\.\.'
readelf -rW "$t" | grep -E '^00000000064e78(98|a0) '
for i in a b; do
    cargo rustc --quiet --offline --locked --manifest-path "$s/Cargo.toml" --release --target-dir "$w/$i" -- --emit=obj
    o=$(echo "$w/$i"/release/deps/*reset*.o)
    section=$(objdump -h "$o" | awk '/collect_reads/ && $2 ~ /^.text/ {print $2}')
    objcopy --dump-section "$section=$w/$i.bin" "$o" "$w/copy.o"
done
cmp "$w/a.bin" "$w/b.bin"
sha256sum "$w/"{a,b}.bin
rustc --edition 2024 "$p/check.rs" -L dependency="$w/a/release/deps" --extern node115_funding_read_reset="$w/a/release/libnode115_funding_read_reset.rlib" -o "$w/check"
python3 "$p/replay.py"
for profile in debug release; do
    cargo test --quiet --locked --offline --profile "${profile/debug/dev}" --manifest-path "$s/Cargo.toml" --target-dir "$w/tests" | sed -E 's/finished in .*/finished/'
done
