#!/usr/bin/env bash
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
cd "$here/../../.."
out=${1:?fresh work/subdir}
[[ "$out" =~ ^work/[a-zA-Z0-9_-]+$ ]]
base=research/work-items/RE-005-vote-cleanup-50cd9b0
# Reuse the harness setup, stopping before the old Cargo invocation.
sed '/^export CARGO_TARGET_DIR=/,$d' "$base/build.sh" | bash -s -- "$out"
patch --fuzz=0 -p1 -s -d "$out" < "research/work-items/RE-005-i3912-validator-vote-json/model.patch"
patch --fuzz=0 -p1 -s -d "$out" < "$here/register.patch"

# The original harness has a binary target. Use an empty root to build
# locked offline dependencies and then compile the two actual crates below.
printf 'fn main() {}\n' > "$out/harness/src/bin/deps_only.rs"
rustc +1.95.0 -Vv
export CARGO_TARGET_DIR="$PWD/$out" CARGO_PROFILE_RELEASE_CODEGEN_UNITS=6
RUSTFLAGS='-C save-temps' cargo +1.95.0 build --quiet --release --offline --locked -j1 \
    --target x86_64-unknown-linux-gnu --manifest-path "$out/harness/Cargo.toml" \
    --features separate-unit,l1-vote-text --bin deps_only
deps="$PWD/$out/x86_64-unknown-linux-gnu/release/deps"
flags=(--edition=2021 --target x86_64-unknown-linux-gnu -L "dependency=$deps" \
       -L "dependency=$PWD/$out/release/deps" -Copt-level=3 -Coverflow-checks=yes)
libs=()
for name in chrono const_hex serde serde_json rmp_serde tikv_jemallocator; do
    files=("$deps"/lib"$name"-*.rlib)
    [[ ${#files[@]} == 1 && -f "${files[0]}" ]]
    libs+=(--extern "$name=${files[0]}")
done
mkdir "$out/model" "$out/link"
rustc +1.95.0 --crate-name node115_alt_trading_action_serialize "${flags[@]}" \
    -Cembed-bitcode=yes -Ccodegen-units=6 --crate-type lib --out-dir "$out/model" \
    "$out/action/src/lib.rs" "${libs[@]:0:8}" --cfg 'feature="l1-vote-text"'
rustc +1.95.0 --crate-name shared "${flags[@]}" -Clto=thin -Csave-temps \
    --extern "node115_alt_trading_action_serialize=$out/model/libnode115_alt_trading_action_serialize.rlib" \
    "${libs[@]:4}" --out-dir "$out/link" "$out/harness/src/bin/shared.rs" \
    -Ccodegen-units=4 --cfg 'feature="separate-unit"' --cfg 'feature="l1-vote-text"'
python3 -B "$here/replay.py" --link 0x46d1dd0 "$out/link/shared" "${@:2}"
