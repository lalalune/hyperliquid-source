#!/usr/bin/env bash
# At repository root. Compile Rust only. Never link or run the capture.
set -euo pipefail
out=work/${1:?fresh output name}
mkdir "$out"
base=research/work-items/RE-001-node115-p06-l1map-readers/harness
cp -R "$base" "$out/harness"
cp "$(dirname "$0")/rows.rs" "$out/harness/l/src/lib.rs"
sed -i 's@"../../RE-@"../../../research/work-items/RE-@g; s@"../../../../src/@"../../../src/@g' "$out/harness/Cargo.toml"
printf '\n[profile.release.package.p06rows]\ncodegen-units = 16\n' >>"$out/harness/Cargo.toml"
export CARGO_BUILD_JOBS=4 RUSTFLAGS="-Csymbol-mangling-version=v0"
for mode in shared single; do
    if [[ $mode == single ]]; then
        sed -i '/from_slice::<L1Map<u64, Row>>/d' "$out/harness/l/src/lib.rs"
    fi
    cargo +1.95.0 rustc --offline --locked --release --manifest-path "$out/harness/Cargo.toml" \
        --target-dir "$out/target" --target x86_64-unknown-linux-gnu -p p06rows_bin -- \
        -Clinker=true -Csave-temps -Cllvm-args=-inline-threshold=210 \
        -Cllvm-args=-inlinecold-threshold=45 -Cllvm-args=-inline-cold-callsite-threshold=45
    mkdir "$out/$mode"
    cp "$out"/target/x86_64-unknown-linux-gnu/release/deps/*p06rows-*.rcgu.o.rcgu.o "$out/$mode/"
done
