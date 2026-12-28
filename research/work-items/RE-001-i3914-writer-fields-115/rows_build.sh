#!/usr/bin/env bash
# RE-001 #3914. Use new build directories. All dependency edits stay there.
set -euo pipefail
root=$(realpath "$1")
here=$(dirname "$(realpath "$0")")
cd "$here/../../.."
source_dir=research/work-items/RE-008-node115-consensus-identity-batch-31/harness
keeper=$PWD/research/work-items/RE-001-node115-five-record-names/keep.sh
for tag in base policy; do
    d="$root/$tag"
    p="$d/probe"
    mkdir -p "$p"
    cp -r "$source_dir"/{Cargo.toml,Cargo.lock,src,base_l1map} "$p/"
    sed -i "s|../../../../src/|$PWD/src/|g;s|node-runtime/vendor/rmp-0.8.15|node115-db/vendor/rmp-0.8.14|;s/=0.8.15/=0.8.14/" "$p/Cargo.toml"
    echo "paste = { path = \"$PWD/src/node115-l1-block-number-precompile/vendor/paste-1.0.15\" }" >>"$p/Cargo.toml"
    if [[ $tag == policy ]]; then
        cp -r src/node-runtime/vendor/rmp-serde-1.3.0 "$p/rmps"
        sed -i '/^    fn serialize_f64(self, v: f64)/i\    #[inline(never)]' "$p/rmps/src/encode.rs"
        sed -i "s|$PWD/src/node-runtime/vendor/rmp-serde-1.3.0|$p/rmps|" "$p/Cargo.toml"
    fi
    {
        sed '/^fn main()/,$d' "$source_dir/src/main.rs"
        sed '$d' "$here/rows.rs"
        sed -n '/^fn main()/,$p' "$source_dir/src/main.rs" | sed '1d;s/UniqueKeyState<(), B32, B20, ()>/UniqueKeyState<(), B104, B72, ()>>();\n    pin::<UniqueKeyState<(), B32, NoVoter, ()>/'
    } >"$p/src/main.rs"
    export KEEP="$root/$tag.objects" CARGO_TARGET_DIR="$d/target" CARGO_INCREMENTAL=0 CARGO_HOME="$d/home"
    mkdir "$KEEP"
    export RUSTFLAGS="-Clinker=$keeper --cap-lints allow --remap-path-prefix=$HOME=~"
    for lib in serde_core-1.0.229 rmp-serde-1.3.0; do
        RUSTFLAGS+=" --remap-path-prefix=$PWD/src/node-runtime/vendor/$lib=/home/ubuntu/hl/code_Mainnet/z_vendor/${lib%-*}"
    done
    RUSTFLAGS+=" --remap-path-prefix=$p/rmps=/home/ubuntu/hl/code_Mainnet/z_vendor/rmp-serde"
    cargo +1.95.0 update --offline --manifest-path "$p/Cargo.toml" -p rmp
    cargo +1.95.0 --config 'target.x86_64-unknown-linux-gnu.jemalloc.rustc-cfg=["prefixed"]' build -j3 \
        --release --offline --locked --target x86_64-unknown-linux-gnu --manifest-path "$p/Cargo.toml"
done
d="$root/base"
lib="$d/target/x86_64-unknown-linux-gnu/release/deps"
args=(--edition=2021 -Copt-level=3 -Coverflow-checks=yes -Cembed-bitcode=yes -L dependency="$lib" -L dependency="$d/target/release/deps" --remap-path-prefix="$HOME=~")
for dep in consensus_rmp_batch31 serde rmp_serde tikv_jemallocator; do
    r=("$lib"/lib"$dep"-*.rlib)
    test "${#r[@]}" = 1
    args+=(--extern "$dep=${r[0]}")
done
{
    sed '/^fn main()/,$d' "$source_dir/src/main.rs"
    sed '/^fn main() {/a\    pin::<UniqueKeyStateC<V134, B32, B20, ()>>();' "$here/rows.rs"
} >"$d/vectors.rs"
export KEEP="$root/vectors.objects"
mkdir "$KEEP"
rustc +1.95.0 --crate-name consensus_rmp_batch31 "${args[@]}" -Ccodegen-units=12 -Clto=thin \
    -Clinker="$keeper" "$d/vectors.rs" -o "$d/vectors"
