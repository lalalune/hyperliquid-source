#!/bin/bash
set -euo pipefail
out=${1:?new work directory}
p=$(dirname "$0")
mkdir "$out"
export SOURCE=$PWD/src/node-runtime/vendor/serde-1.0.229
export TARGET=/home/ubuntu/hl/code_Mainnet/z_vendor/serde
# Remap in the dependency build, where the serde location originates.
sed "s|RUSTFLAGS='-C save-temps'|RUSTFLAGS='-C save-temps --remap-path-prefix=$SOURCE=$TARGET'|; /^rustc .*--crate-name alt_action_harness/d" \
    research/work-items/RE-005-i3912-action-decode-outlined/build.sh >"$out/library.sh"
bash "$out/library.sh" "$out/lib" "$out/deps"
bash "$p/build.sh" "$out/input" "$out/deps" "$out/lib"
