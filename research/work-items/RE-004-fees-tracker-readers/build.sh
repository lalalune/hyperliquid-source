#!/bin/bash
# Two builds of each patched harness and one control. Usage: build.sh [out-dir]
# Controls: `strings` holds the builder fees in a plain map, `bytes` has no second by-value user of its maps.
set -euo pipefail
p=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$p/../../.." && pwd)
out=${1:-$root/work/fees-tracker-readers}
mkdir -p "$out/src"
out=$(cd "$out" && pwd)
ln -sfn "$root/research/work-items/RE-001-node115-alt-indexmap-dupkey-visitors" "$out/RE-001-node115-alt-indexmap-dupkey-visitors"
z=/home/ubuntu/hl/code_Mainnet/z_vendor
vendor=$root/src/node-runtime/vendor
export CARGO_INCREMENTAL=0
flags="-C save-temps --remap-path-prefix=$root/src/global-constants/vendor/serde_json-1.0.152=$z/serde_json"
flags+=" --remap-path-prefix=$vendor/serde_core-1.0.229=$z/serde_core"
flags+=" --remap-path-prefix=$root/src/node115-risk-spot-hold-reserve/vendor/hashbrown-0.15.2=$z/hashbrown-0.15.2"
# The MessagePack harness declares jemalloc's symbols and never runs, so they stay undefined in its executable.
export RUSTFLAGS="$flags -C link-arg=-Wl,--unresolved-symbols=ignore-all"
for item in strings:RE-001-node115-vendored-p05-json-access:second:second,plain_builder_fees \
            bytes:RE-002-node115-serde-family-b:rmp,content,walk:rmp,content; do
    IFS=: read -r name packet features control <<<"$item"
    rm -rf "$out/src/$name"
    cp -r "$root/research/work-items/$packet/harness" "$out/src/$name"
    patch -s -d "$out/src/$name" -p2 <"$p/$name.patch"
    # The copy sits as deep as the original (work/<out>/src/<name>), so the relative vendor paths still resolve.
    sed -i "s#\"\\(\\.\\./\\)\\{4\\}src/#\"$root/src/#" "$out/src/$name/Cargo.toml"
    for run in a b control; do
        [ "$run" = control ] && features=$control
        CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 cargo +1.95.0 build --release --locked --offline \
            --manifest-path "$out/src/$name/Cargo.toml" --target-dir "$out/$name-$run" --features "$features" \
            >"$out/$name-$run.log" 2>&1
        find "$out/$name-$run" -name "*.bc" -delete
    done
done
