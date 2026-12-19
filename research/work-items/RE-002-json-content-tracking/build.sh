#!/bin/bash
set -euo pipefail
p=$(dirname "$0")
base=work/tracking-115/${1:?new build name}
test ! -e "$base"
export RUSTFLAGS="-C save-temps --remap-path-prefix=$PWD=/src --remap-path-prefix=$HOME/.cargo=/cargo"
export CARGO_TARGET_DIR="$PWD/$base/target"
for mode in content newer split solo later; do
    d=$base/$mode
    mkdir -p "$d/src" "$d/jem"
    cp "$p/probe.toml" "$d/Cargo.toml"
    cp "$p/Cargo.lock" "$d/"
    cp "$p/main.rs" "$d/src/"
    sed 's,^path = .*,path = "jem_abi.rs",' research/work-items/RE-002-node115-json-tracked-seeds/jem/Cargo.toml >"$d/jem/Cargo.toml"
    cp research/work-items/RE-002-i3929-sysroot-btree-fromiter-census/harness/jem_abi.rs "$d/jem/"
    units=1
    case $mode in
        newer)
            sed -i 's/=0.1.17/=0.1.20/' "$d/Cargo.toml"
            cp "$p/newer.lock" "$d/Cargo.lock";;
        later)
            sed -i 's|path = ".*", version = "=1.0.152"|version = "=1.0.154"|' "$d/Cargo.toml"
            cp "$p/later.lock" "$d/Cargo.lock";;
        split) units=16;;
        solo) sed -i '/Vec<u64>/d' "$d/src/main.rs";;
    esac
    cargo +1.95.0 build -j5 --target x86_64-unknown-linux-gnu --offline --locked --release \
        --manifest-path "$d/Cargo.toml" --config "profile.release.package.serde_path_to_error.codegen-units=$units"
    dir=$CARGO_TARGET_DIR/x86_64-unknown-linux-gnu/release
    key=$(find "$dir/deps" -samefile "$dir/json_seed_abi")
    cp "$key".json_seed_abi.*rcgu.o "$key".serde_path_to_error-*.o "$d/"
    echo "$mode $units"
    nm -S -C "$dir/json_seed_abi" | grep -E 'trigger_impl|serde_path_to_error::de::(TrackedSeed|SeqAccess|Deserializer).*::(next_element_seed|deserialize)|serde_json::de::(SeqAccess|MapAccess).*next_(element|value)_seed'
done
