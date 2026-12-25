#!/usr/bin/env bash
set -euo pipefail
q=research/work-items/RE-009-node115-checkpoint-scan-calls/drop-frames
e=research/work-items/RE-009-node115-checkpoint-scan-errors
probe=research/work-items/RE-002-node115-hashbrown-anyhow-message-drops/probe.rs
echo "53fb0bd79c1d328f51fb2a044dbf299537477e712470cec4fa84654f6beca27a  $probe" | sha256sum -c -
mkdir -p work
p=$(mktemp -d work/frames3910.XXXXXXXX)
cp "$q/Cargo.lock" "$e/paths.rs" "$p"
sed 's|../../../src|../../src|;s|../RE-009|../../research/work-items/RE-009|' "$e/Cargo.toml" > "$p/Cargo.toml"
sed 's|../../../src|../../src|' "$e/scan.rs" > "$p/scan.rs"
rustc +1.95.0 -Vv
for n in a b; do
    CARGO_TARGET_DIR="$PWD/$p/$n" RUSTFLAGS='-C save-temps' cargo +1.95.0 build --quiet -j6 --lib --offline --locked --release --manifest-path "$p/Cargo.toml"
    deps=$p/$n/release/deps
    anyhow=("$deps"/libanyhow-*.rlib)
    jem=("$deps"/libtikv_jemallocator-*.rlib)
    test "${#anyhow[@]}:${#jem[@]}" = 1:1
    for c in 2 4; do
        mkdir "$p/$n/$c"
        rustc +1.95.0 --cfg msg --crate-name error_probe --edition 2021 --target x86_64-unknown-linux-gnu \
            -C overflow-checks=yes -C lto=thin --emit=obj -C codegen-units="$c" -C opt-level=3 \
            --cfg owned --cfg borrowed -C save-temps --out-dir "$p/$n/$c" -L "dependency=$deps" \
            --extern "anyhow=${anyhow[0]}" --extern "tikv_jemallocator=${jem[0]}" "$probe"
    done
done
python3 -B "$q/check_frames.py" "$p/a" "$p/b"
python3 -B "$q/candidates.py" "$p/a" "$p/b" "$p"
cmp "$p/delegated.hex" "$q/delegated.hex"
cmp "$p/candidates.json" "$q/candidates.json"
