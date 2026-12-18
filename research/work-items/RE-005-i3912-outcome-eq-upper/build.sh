#!/usr/bin/env bash
set -euo pipefail
out=${1:?use a fresh directory under work/}
[[ $out == work/* && ! -e $out ]]
p=research/work-items/RE-001-node115-alt-vote-ordering
mkdir -p "$out/probe"
git archive 57a0c0064164676723a35b5166805a771190a822:"$p" Cargo.toml Cargo.lock rust-toolchain.toml base-types src | tar -x -C "$out/probe"
git apply --unidiff-zero --directory="$out/probe" research/work-items/RE-005-outcome-eq-4e0a200/outline.patch
if [[ ${2:-} != derived ]]; then
    src="$out/probe/src/action.rs"
    grep -Fxq '    SetSubDeployers(UnvalidatedCollection<Vec<SetSubDeployerInput>>),' "$src"
    sed -i 's/SetSubDeployers(UnvalidatedCollection<Vec<SetSubDeployerInput>>)/SetSubDeployers(SubDeployers)/' "$src"
    cat "$(dirname "$0")/subdeployers.rs" >> "$src"
fi
export CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR="$PWD/$out"
export RUSTFLAGS='-Csymbol-mangling-version=v0 -Csave-temps'
cargo +1.95.0 build --offline --release --locked --bins --manifest-path "$out/probe/Cargo.toml"
