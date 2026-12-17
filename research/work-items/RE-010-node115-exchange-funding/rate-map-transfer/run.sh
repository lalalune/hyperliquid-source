set -euo pipefail
p=$(dirname "$0")
s=src/node115-funding-read-reset
w=work/i3919/transfer
t=artifacts/node/115/hl-node
mkdir -p "$w"
rustc -V
python3 -V
readelf --version | head -1
sha256sum "$t" "$s"/{Cargo.lock,lib.rs} src/node115-base/src/l1_map.rs "$p/probe.rs" research/work-items/RE-001-node115-foundation-map-float/{records.json,rebuilt.hex}
readelf -wf "$t" | grep -E 'pc=000000000(2bdf8f0|2dc13a0|2378630|24465c0|24c7360|23b9ba0|24bb830|26deb80|44770f0)\.\.' > "$w/fde"
readelf -Wr "$t" | grep -E '^000000000(64df770|64e78a8|64df4a0|642faf0) ' > "$w/slots"
cat "$w"/{fde,slots}
python3 "$p/verify.py"
cargo build --quiet --locked --offline --release --manifest-path "$s/Cargo.toml" --target-dir "$w"
for opt in 0 3; do
    rustc --edition 2024 -Copt-level=$opt -Coverflow-checks=yes "$p/probe.rs" -L dependency="$w/release/deps" --extern node115_funding_read_reset="$w/release/libnode115_funding_read_reset.rlib" -o "$w/probe"
    "$w/probe" > "$w/out$opt"
done
cmp "$w/out0" "$w/out3"
cat "$w/out3"
