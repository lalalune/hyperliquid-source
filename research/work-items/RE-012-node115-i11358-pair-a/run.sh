#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../../.."
p=research/work-items/RE-012-node115-i11358-pair-a
w="$PWD/work/i11358-pair-a"
mkdir -p "$w"
export TMPDIR="$w" CARGO_HOME="$w/cargo" CARGO_TARGET_DIR="$w/target"
export CARGO_BUILD_JOBS=1 CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=0 CARGO_NET_OFFLINE=true
export PATH="$(dirname "$(rustup which --toolchain 1.95.0 rustc)"):$PATH"
echo "RE-012 #11358 pair-a | bash $p/run.sh"
uname -sm
git rev-parse HEAD
rustc -V
cargo -V
python3 -V
rustfmt --edition 2024 --check --config skip_children=true "$p"/{integration,startup}.rs
sha256sum artifacts/node/115/{hl-node,node_metadata.json}
sha256sum -c "$p/sources.sha256"
python3 -B "$p/verify.py"
cargo build --manifest-path src/node-runtime/Cargo.toml --lib --locked --offline -j1 > "$w/build.log" 2>&1 || { tail -40 "$w/build.log"; exit 1; }
dep="$CARGO_TARGET_DIR/debug/deps"
args=()
for name in node_runtime node115_abci node115_base node115_startup_output node115_cli_validators global_constants net_utils chrono; do
    libs=("$dep"/lib"$name"-*.rlib)
    [[ ${#libs[@]} == 1 && -f ${libs[0]} ]] || { echo "ambiguous or missing $name rlib" >&2; exit 1; }
    args+=(--extern "$name=${libs[0]}")
done
rustc --edition=2024 --test "$p/integration.rs" -L "dependency=$dep" "${args[@]}" -o "$w/integration"
"$w/integration" --test-threads=1 --nocapture
