#!/bin/bash
set -eu
if [ "$#" -ne 1 ]; then
    echo "usage: $0 <arg1>" >&2
    exit 2
fi
p=$(dirname "$0")
dir=$1
mkdir "$dir"
python3 -B "$p/stage.py" "$dir/h" "${@:2}"
export CARGO_INCREMENTAL=0 CARGO_BUILD_JOBS=5
export RUSTFLAGS='-Csave-temps -Csymbol-mangling-version=v0'
target=x86_64-unknown-linux-gnu
for limit in 100; do
    cargo +1.95.0 rustc --offline --locked --release --target "$target" \
        --target-dir "$dir/out" --manifest-path "$dir/h/b/Cargo.toml" \
        -- -Cllvm-args=-import-instr-limit="$limit"
    mkdir "$dir/l$limit"
    mv "$dir/out/$target/release/deps"/alt_state_decode_bin-*.alt_state_decode-*.rcgu.o.rcgu.o "$dir/l$limit/"
done
