set -euo pipefail
p=$(dirname "$0")
w=$1
deps=$w/deps/release/deps
t=("$deps"/libtokio-*.rlib)
a=("$deps"/libtikv_jemallocator-*.rlib)
common=(rustc +1.95.0 --edition=2021 -Coverflow-checks=yes -Clto=thin -Cllvm-args=-threads=2
        -Copt-level=3 -Ldependency="$deps" --extern="tokio=$t" --cap-lints allow -Ccodegen-units=2)
"${common[@]}" --crate-type=rlib --crate-name=messages --out-dir="$w"  "$p/../RE-008-node115-consensus-identity-batch-17/source/messages.rs"
mkdir -p "$w/out"
"${common[@]}" -Csave-temps --crate-type=bin --extern="tikv_jemallocator=$a"  --crate-name=probe --extern="messages=$w/libmessages.rlib" --out-dir="$w/out"  -Cllvm-args=-inline-threshold=275 -Cllvm-args=-memssa-check-limit=2 "${@:2}" "$p/probe.rs"
