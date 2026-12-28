#!/usr/bin/env bash
set -euo pipefail
export LC_ALL=C
here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../../.." && pwd)
node=${1:-${HL_NODE:-"$repo/artifacts/node/115/hl-node"}}
node=$(realpath "$node")
if [[ ! -r "$node" ]]; then
    echo "Pass the path of the node #115 ELF as argument 1 or set HL_NODE." >&2
    exit 1
fi
version=$(nice -n 15 rustc -V)
echo "$version"
[[ "$version" == 'rustc 1.95.0 (59807616e 2026-04-14)' ]]
[[ $(nice -n 15 rustc -vV) == *'host: x86_64-unknown-linux-gnu'* ]]

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$work"
ln -s "$here/src" src
# Read only the pinned upstream source trees. Sparse clones need these blobs locally.
hold=src/node115-risk-spot-hold-release/vendor
keyed=src/node115-risk-spot-keyed-refresh/vendor
sys=tikv-jemalloc-sys-0.6.1+5.3.0-1-ge13ca993e8ccb9ba9847cc330696e02839f328f7
declare -A vendor=(
    [num_traits]=src/node-runtime/vendor/num-traits-0.2.19/src
    [chrono]=src/node115-base/vendor/chrono-0.4.38/src
    [equivalent]="$hold/equivalent-1.0.2/src"
    [hashbrown]="$hold/hashbrown-0.15.4/src"
    [indexmap]="$hold/indexmap-2.10.0/src"
    [libc]=src/net-utils/vendor/libc-0.2.191/src
    [tikv_jemalloc_sys]="$keyed/$sys/src"
    [tikv_jemallocator]="$keyed/tikv-jemallocator-0.6.0/src"
)
mkdir deps
GIT_ALLOW_PROTOCOL= git -C "$repo" archive HEAD "${vendor[@]}" | tar -x -C deps
compile() {
    nice -n 15 rustc --edition=2021 -Copt-level=3 -Coverflow-checks=yes -Ccodegen-units=16 -L . "$@"
}
dependency() {
    compile --cap-lints allow --crate-type lib --crate-name "$1" "deps/${vendor[$1]}/lib.rs" "${@:2}"
}
dependency num_traits
dependency chrono --extern num_traits=libnum_traits.rlib
dependency equivalent
dependency hashbrown
dependency indexmap --extern hashbrown=libhashbrown.rlib --extern equivalent=libequivalent.rlib --cfg 'feature="std"'
dependency libc
dependency tikv_jemalloc_sys --cfg prefixed --extern libc=liblibc.rlib
dependency tikv_jemallocator --extern libc=liblibc.rlib --extern tikv_jemalloc_sys=libtikv_jemalloc_sys.rlib

model=(--crate-name l1 --crate-type lib src/l1.rs --extern chrono=libchrono.rlib --extern indexmap=libindexmap.rlib)
reader=(--crate-name user_fees src/main.rs --extern chrono=libchrono.rlib)
# The only executable built and run is the Rust unit test harness, using System.
compile "${model[@]}" --cfg fixtures -o libfixtures.rlib
compile "${reader[@]}" --extern l1=libfixtures.rlib --test -o tests
./tests --test-threads=1

# Preserve the ThinLTO objects. No native jemalloc library or executable is linked.
compile "${model[@]}" --extern tikv_jemallocator=libtikv_jemallocator.rlib
compile "${reader[@]}" --extern l1=libl1.rlib -Clto=thin -Csave-temps -Clinker=true
python3 -B "$here/compare.py" "$node" user_fees.user_fees.*.rcgu.o user_fees.l1.*.rcgu.o
