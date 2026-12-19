#!/bin/bash
set -eu
p=$(dirname "$0")
base=work/drop-path-115/${1:?new build name}
test ! -e "$base"
export RUSTFLAGS="-C save-temps --remap-path-prefix=$PWD=/src --remap-path-prefix=$HOME/.cargo=/cargo"
export CARGO_TARGET_DIR="$PWD/$base/target"
src=research/work-items/RE-002-json-content-tracking
d=$base/probe
mkdir -p "$d/src" "$d/jem"
cp "$src/probe.toml" "$d/Cargo.toml"
cp "$src/Cargo.lock" "$d/"
sed 's,^path = .*,path = "jem_abi.rs",' research/work-items/RE-002-node115-json-tracked-seeds/jem/Cargo.toml >"$d/jem/Cargo.toml"
cp research/work-items/RE-002-i3929-sysroot-btree-fromiter-census/harness/jem_abi.rs "$d/jem/"
for mode in keep alone split newer; do
    cp "$p/main.rs" "$d/src/"
    if [[ $mode == alone ]]; then sed -i '/std::io::Error/d' "$d/src/main.rs"; fi
    n=1
    if [[ $mode == split ]]; then n=16; fi
    if [[ $mode == newer ]]; then
        sed -i 's/=0.1.17/=0.1.20/' "$d/Cargo.toml"
        cp "$src/newer.lock" "$d/Cargo.lock"
    fi
    cargo +1.95.0 rustc -j5 --target x86_64-unknown-linux-gnu --offline --locked --release --manifest-path "$d/Cargo.toml" -- -Ccodegen-units=$n
    dir=$CARGO_TARGET_DIR/x86_64-unknown-linux-gnu/release
    key=$(find "$dir/deps" -samefile "$dir/json_seed_abi")
    mkdir "$base/$mode"
    mv "$key".json_seed_abi.*rcgu.o "$base/$mode/"
    nm -S -C "$dir/json_seed_abi" | grep -E 'drop_in_place.*serde_path_to_error|drop_in_place.*std::io::error::Error|json_seed_abi::boxed'
done
