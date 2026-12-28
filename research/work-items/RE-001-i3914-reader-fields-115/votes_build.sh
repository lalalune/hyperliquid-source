#!/usr/bin/env bash
# RE-001 #3914. Capture post-ThinLTO objects only. Run from repository root.
set -euo pipefail
d=$(realpath "$1")
export CARGO_TARGET_DIR="$d/target" CARGO_INCREMENTAL=0
export RUSTFLAGS="-Clinker=$PWD/research/work-items/RE-001-node115-five-record-names/keep.sh -Csymbol-mangling-version=v0 --cap-lints allow --remap-path-prefix=$HOME=~"
for spec in node-runtime/vendor/serde_core-1.0.229 node-runtime/vendor/rmp-serde-1.3.0 node115-risk-spot-hold-reserve/vendor/hashbrown-0.15.2;do
 lib=${spec##*/}
 sub=${lib%-*}
 if [[ $sub == hashbrown ]];then sub=$lib;fi
 RUSTFLAGS+=" --remap-path-prefix=$PWD/src/$spec=/home/ubuntu/hl/code_Mainnet/z_vendor/$sub"
done
for tag in units8 pair; do
 if [[ $tag == pair ]]; then
  profile=release
  path=research/work-items/RE-008-alt-pair-contexts/harness
 else
  profile=units8
  path=research/work-items/RE-008-alt-global-votes/harness
 fi
 export KEEP="$d/$tag.objects";mkdir "$KEEP"
 cargo +1.95.0 --config 'target.x86_64-unknown-linux-gnu.jemalloc.rustc-cfg=["prefixed"]' build --manifest-path "$path/Cargo.toml" --target x86_64-unknown-linux-gnu --offline --locked --profile "$profile" -j3
done
p=research/work-items/RE-001-node115-foundation-json-evm-user-rows
t=x86_64-unknown-linux-gnu
export CARGO_TARGET_DIR="$d/rows-target" KEEP="$d/rowbase.objects";mkdir "$KEEP"
cargo +1.95.0 --config 'target.x86_64-unknown-linux-gnu.jemalloc.rustc-cfg=["prefixed"]' rustc --manifest-path "$p/Cargo.toml" --bin row_reads --target "$t" --offline --locked --release -j3 -- -Ccodegen-units=16
lib="$CARGO_TARGET_DIR/$t/release/deps"
args=()
for k in serde alt_state_decode rmp_serde tikv_jemallocator;do
 f=("$lib"/lib"$k"-*.rlib)
 test "${#f[@]}" = 1; test -f "${f[0]}"
 args+=(--extern "$k=${f[0]}")
done
export KEEP="$d/vote2.objects"
mkdir "$KEEP"
rustc +1.95.0 --edition=2021 --target="$t" -Copt-level=3 -Clto=thin -Coverflow-checks=on $RUSTFLAGS --out-dir "$d" -L dependency="$lib" -L dependency="$CARGO_TARGET_DIR/release/deps" "${args[@]}" -Ccodegen-units=16 --cfg walk_second --crate-name vote_rows research/work-items/RE-001-node115-foundation-vote-pair/vote.rs
