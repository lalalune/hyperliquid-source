#!/bin/bash
set -euo pipefail
p=$(dirname "$0")
seed=research/work-items/RE-002-json-content-tracking
base=work/content-path-115/${1:?new build name}
test ! -e "$base"
export RUSTFLAGS="-C save-temps --remap-path-prefix=$PWD=/src --remap-path-prefix=$HOME/.cargo=/cargo"
export CARGO_TARGET_DIR="$PWD/$base/target"
for mode in value reader plain combined; do
    d=$base/$mode
    mkdir -p "$d/src" "$d/jem"
    cp "$seed/probe.toml" "$d/Cargo.toml"
    printf '\n[features]\nvalue = []\nreader = []\n' >> "$d/Cargo.toml"
    cp "$seed/Cargo.lock" "$d/"
    cp "$p"/{main,lib}.rs "$d/src/"
    sed 's,^path = .*,path = "jem_abi.rs",' research/work-items/RE-002-node115-json-tracked-seeds/jem/Cargo.toml >"$d/jem/Cargo.toml"
    cp research/work-items/RE-002-i3929-sysroot-btree-fromiter-census/harness/jem_abi.rs "$d/jem/"
    units=16
    features=$mode
    case $mode in
        plain) features="";;
        reader) units=4;;
        combined) features=value,reader; units=4;;
    esac
    cargo +1.95.0 build -j5 --target x86_64-unknown-linux-gnu --offline --locked --release \
        --manifest-path "$d/Cargo.toml" --config "profile.release.package.serde_path_to_error.codegen-units=1" \
        --config "profile.release.package.json_seed_abi.codegen-units=$units" --features "$features"
    dir=$CARGO_TARGET_DIR/x86_64-unknown-linux-gnu/release
    key=$(find "$dir/deps" -samefile "$dir/json_seed_abi")
    cp "$key".json_seed_abi-*.rcgu.o "$key".serde_path_to_error-*.o "$d/"
    echo "$mode $units"
    nm -S -C "$dir/json_seed_abi" | grep -E 'trigger_impl|serde_path_to_error::de::(TrackedSeed|SeqAccess|MapAccess|Deserializer).*::(next_element_seed|next_key_seed|deserialize)|ContentVisitor.*visit_(map|seq)'
done
