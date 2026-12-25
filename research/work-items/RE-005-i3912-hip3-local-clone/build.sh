#!/bin/bash
# Local and alternate Hip3DeployAction callers in distinct ThinLTO units, Linux #115.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
peer=${CLONE_PACKET:-"$here/../RE-005-i3912-clone-wire"}
base=$PWD/research/work-items/RE-005-node115-action-clone-local/harness
out=$PWD/work/${1:?fresh directory name under work/}
[[ "$1" =~ ^[a-z0-9_-]+$ && ! -e "$out" ]] || exit 2
test "$(rustc +1.95.0 -vV | awk '/^commit-hash:/ {print $2}')" = 59807616e1fa2540724bfbac14d7976d7e4a3860
test "$(rustc +1.95.0 -vV | awk '/^host:/ {print $2}')" = x86_64-unknown-linux-gnu
test "$(sha256sum "$peer/hip3.patch" | cut -d' ' -f1)" = 69577b284ea8ab93f0511362ab0c909152bc96203aab7f55213ed1158b500b42
rustc +1.95.0 -vV
probe=$out/h/harness
mkdir -p "$probe"
cp -R "$base"/{Cargo.toml,Cargo.lock,src,action_traits_crate} "$probe/"
ln -s "$PWD/research/work-items/RE-012-node115-tuple-line-writers" "$out/RE-012-node115-tuple-line-writers"
patch --batch --fuzz=0 -p1 -d "$probe" < "$peer/hip3.patch"
patch --batch --fuzz=0 -p1 -d "$probe" < "$here/local.patch"
export CARGO_INCREMENTAL=0 CARGO_BUILD_JOBS=1 CARGO_TARGET_DIR="$out/build"
export RUSTFLAGS="-Csave-temps -Cllvm-args=-threads=1"
cargo +1.95.0 rustc --release --offline --locked -j1 --bin wave7-action-traits \
    --manifest-path "$probe/Cargo.toml" -- -Ccodegen-units=4 \
    --remap-path-prefix="$(rustc +1.95.0 --print sysroot)/lib/rustlib/src/rust=/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860"
nm -S --radix=d --defined-only "$out"/build/release/deps/wave7_action_traits-*.wave7_action_traits.*-cgu.*.rcgu.o | \
    grep -E '(Hip3DeployAction|node115_action_traits\.\.Action).*Clone.*5clone17'
