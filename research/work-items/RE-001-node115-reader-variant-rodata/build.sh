#!/bin/bash
set -euo pipefail
out=${1:?fresh directory}
p=research/work-items/RE-008-alt-state-type-decoders
mkdir -p "$out"
bash "$p/build.sh" state "$out/vt" --features full,vote-tracker >"$out/vt.log" 2>&1
bash "$p/build.sh" misc "$out/alerts" --features alerts >"$out/alerts.log" 2>&1
p=research/work-items/RE-002-node115-deps-wave-alloy-serde
all=pack-slice,pack-read,json-str,json-slice,json-value,encode,wrapped
for key in pack4 all8 all64; do
    features=$all
    if [ "$key" = pack4 ]; then features=pack-slice; fi
    RUSTFLAGS="-C save-temps --remap-path-prefix=$PWD=/src" CARGO_PROFILE_RELEASE_CODEGEN_UNITS=${key//[a-z]/} \
       cargo +1.95.0 rustc -j3 --release --offline --locked --features "$features" \
       --bin alloy_codecs --manifest-path "$p/Cargo.toml" --target-dir "$out/$key/x86_64-unknown-linux-gnu" \
       -- -Clinker=true > "$out/$key.log" 2>&1
done
