#!/bin/bash
set -euo pipefail
p=$(realpath "$(dirname "$0")")
cd "$p/../../.."
out=$PWD/work/fees-tier-bridge
manifest=$p/../RE-002-node115-rayon-bridge-jobs/Cargo.toml
rustc +1.95.0 -Vv
for trial in a b; do
    deps=$out/$trial/lib
    CARGO_TARGET_DIR=$deps cargo +1.95.0 build --locked --offline --release -j 4 --manifest-path "$manifest"
    libs=$deps/release/deps
    rayon=("$libs"/librayon-*.rlib)
    jem=("$libs"/libjem_abi-*.rlib)
    compile() {
        mkdir -p "$out/$trial/$1"
        rustc +1.95.0 --edition=2021 -O --crate-type lib --crate-name bridge \
            -Coverflow-checks=yes --emit=obj -Ccodegen-units="$2" \
            -L "dependency=$libs" --extern "rayon=$rayon" --extern "jem_abi=$jem" \
            --out-dir "$out/$trial/$1" "$3"
    }
    compile split 16 "$p/bridge.rs"
    compile single 1 "$p/bridge.rs"
    sed 's/type Change = \[u64; 19\]/type Change = [u64; 18]/' "$p/bridge.rs" >"$out/$trial/short.rs"
    compile short 16 "$out/$trial/short.rs"
done
