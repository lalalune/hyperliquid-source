#!/usr/bin/env bash
# Offline replay against an already built hl-node library and its own dependencies.
set -euo pipefail
export CARGO_NET_OFFLINE=true RUSTUP_TOOLCHAIN=1.95.0 PYTHONDONTWRITEBYTECODE=1
packet="$(cd "$(dirname "$0")" && pwd)"
root="$(realpath "$1")"
deps="$(realpath "$2")"
shift 2
if (( !$# )); then
    set -- hl_node-5009d3194f3628b7 node_runtime-7102a73dc1c63e1a node115_abci-52e8c3810913203d node115_db-b7009e6c1cba40e0 node115_rocksdb_checkpoint-56e861124cbc4a6b
fi
(( $# == 5 ))
(cd "$root" && sha256sum --check "$packet/inputs.sha256")
args=()
for lib in "$@"; do
    file="$deps/lib$lib.rlib"
    sha256sum "$file"
    args+=(--extern "${lib%-*}=$file")
done
scratch="$(mktemp -d)"
trap 'rm -rf -- "$scratch"' EXIT
cd "$scratch"
export TMPDIR="$scratch"
ln -s "$root/src" src
cp "$packet/check.rs" .
rustc -Vv
python3 -V
set -x
rustc --edition=2024 -C debuginfo=0 -C codegen-units=1 -C link-arg=-Wl,--threads=1 -L dependency="$deps" "${args[@]}" check.rs -o check
./check --export
sha256sum common.txt
python3 -B "$packet/roots.py" "$root" common.txt
./check
python3 -B "$packet/roots.py" "$root" common.txt .
