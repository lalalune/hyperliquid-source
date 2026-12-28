#!/usr/bin/env bash
# Offline node #115 reader comparison, using the three existing locked probes.
set -euo pipefail
root=$(realpath "$(dirname "$0")/../../..")
out=$(realpath -m "${1:?choose a new output directory under work/}")
cd "$root"
rustc +1.95.0 -Vv
function compile_readers {
    local family=$1 count=$2 bin=$3
    local src="research/work-items/RE-002-node115-deps-wave-$family"
    if [[ $family == deployments ]]; then
        # Keep the probe's external E spelling. The visitor text names the Rust variant.
        mkdir -p work/readers3912
        local probe
        probe=$(mktemp -d work/readers3912/deployments.XXXXXX)
        cp -R "$src"/{Cargo.toml,Cargo.lock,src,u,jem} "$probe/"
        sed -i 's|../../RE-002-i3929-|../../../../research/work-items/RE-002-i3929-|' "$probe/jem/Cargo.toml"
        sed -i 's/^    E { n: RestartPeriod, p: GasAuctionChangeParams },$/    #[serde(rename = "E")] EnableAndRestart { n: RestartPeriod, p: GasAuctionChangeParams },/' "$probe/src/vote.rs"
        grep -q 'EnableAndRestart' "$probe/src/vote.rs"
        src=$probe
    fi
    local objects="$out/$family/u$count.objects"
    local features=()
    [[ $count != *s ]] || features=(--features shared)
    mkdir -p "$out/$family"
    mkdir "$objects"
    local dest
    dest=$(mktemp -d "$out/build.XXXXXX")
    RUSTFLAGS="-C save-temps --remap-path-prefix=$root=/src --remap-path-prefix=$root/src/node-runtime/vendor/serde-1.0.229=/home/ubuntu/hl/code_Mainnet/z_vendor/serde" \
        CARGO_PROFILE_RELEASE_CODEGEN_UNITS=${count%s} CARGO_TARGET_DIR="$dest" \
        cargo +1.95.0 build --release --locked --offline -j4 "${features[@]}" --manifest-path "$src/Cargo.toml"
    ln "$dest"/release/deps/"$bin"-*.o "$objects/"
    cargo +1.95.0 clean --locked --offline --target-dir "$dest" --manifest-path "$src/Cargo.toml"
}
compile_readers deployments 8 requests
compile_readers deployments 16 requests
compile_readers requests 16s requests
compile_readers operations 8 operations
compile_readers operations 32 operations
