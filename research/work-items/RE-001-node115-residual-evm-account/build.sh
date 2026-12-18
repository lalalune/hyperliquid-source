#!/bin/bash
set -eu
p=$(dirname "$0")
base=research/work-items/RE-011-node115-evm-block-writers
for pass in first repeat; do
    d=$1/$pass
    mkdir -p "$d"
    cp -R "$base/harness" "$d/"
    h=$d/harness
    cat "$p/account.rs" >>"$h/l/src/lib.rs"
    sed -i '/pub fn exercise()/a\    if let Some(a) = black_box(None::<CompactAccount>) { all(\&a); }' "$h/l/src/lib.rs"
    RUSTFLAGS='-C save-temps' cargo +1.95.0 rustc --offline --release --locked -j 4 \
        --manifest-path "$h/Cargo.toml" --target-dir "$d/target" -p evm_ser_bin -- -Ccodegen-units=16
done
