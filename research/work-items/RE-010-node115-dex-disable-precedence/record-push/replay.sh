#!/bin/bash
set -euo pipefail
b=artifacts/node/115/hl-node
echo 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  artifacts/node/115/hl-node' | sha256sum -c -
p=$(dirname "$0")
d=$(mktemp -d work/record.XXXXXX)
rustc -Vv
python3 -V
objdump --version | head -1
sha256sum "$b" "$p/probe.rs" src/dex-registry/src/registry/asset.rs
readelf -WS "$b"|grep -E ' (\.text|\.plt) '
readelf -wf "$b"|grep -E 'pc=0*(3c42130|3d16b20|43bbe20|635de30)'
readelf -Wr "$b" | grep -E '^0*(64e60f0|64df4a0|64ee178)' | tee "$d/slots"
for range in 3c422ec:3c422f9 3d16b20:3d16b84 63f0a50:63f0a60; do
    objdump -d -Mintel --start-address="0x${range%:*}" --stop-address="0x${range#*:}" "$b"
done
for build in first second; do
    out="$d/$build"
    cargo build -q --offline --locked --release --manifest-path src/dex-registry/Cargo.toml --target-dir "$out"
    for kind in default jemalloc; do
        o="$out/$kind.o"
        rustc --crate-type lib -O --edition 2021 --emit=obj --cfg "$kind" "$p/probe.rs" \
            --extern dex_registry="$out/release/libdex_registry.rlib" -L dependency="$out/release/deps" -o "$o"
        sym=$(nm "$o" | awk '/ T .*append_asset_record/{print $3}')
        test -n "$sym"
        objcopy --dump-section ".text.$sym=$out/$kind.raw" "$o"
        objdump -dr -Mintel -j ".text.$sym" "$o" | tail -n+4 >"$out/$kind.dump"
        cat "$out/$kind.dump"
        nm -S "$o" | grep ' T .*append_asset_record' | tee "$out/$kind.sym"
    done
done
python3 "$p/compare.py" "$d" "$b" | tee "$d/body.json"
if test -f "$p/body.json"; then cmp "$d/body.json" "$p/body.json"; fi
test "$(od -An -tx1 -v "$d/first/jemalloc.raw" | tr -d " \n")" = "$(cat "$p/append.hex")"
