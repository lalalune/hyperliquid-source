#!/usr/bin/env bash
# Run at the repository root. No link and no execution of captured code.
set -euo pipefail
model=research/work-items/RE-005-node115-vote-msgpack-serializers
out=work/limits3912/${1:?give a fresh output directory name}
mkdir -p work/limits3912
mkdir "$out"
cp -R "$model"/{actions,second,src} "$out/"
sed -i 's/B(Option<u64>)/B(Option<Text>)/;s/^        w: u64,/        w: Unvalidated<u64>,/' "$out/actions/src/vg.rs"
export RUSTFLAGS="-Csymbol-mangling-version=v0" CARGO_INCREMENTAL=0
cargo +1.95.0 rustc --manifest-path "$out/second/Cargo.toml" --offline --locked \
    --release --quiet -j 2 --target-dir "$out/target" -- -Csave-temps -Clinker=true
