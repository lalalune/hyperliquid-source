#!/bin/bash
# Run from repo root. The locked allocator build is shared with the cache experiment.
set -euo pipefail
p=$(dirname "$0")
out=${1:-work/runtime-gossip-115/evm-pair}
mkdir -p "$out"
if [[ -z ${DEPS_DIR:-} ]]; then
    allocator="$p/../RE-012-node115-gossip-error-ownership"
    cp "$allocator/error.rs" "$out"
    cp "$allocator/probe.toml" "$out/Cargo.toml"
    cp "$allocator/probe.lock" "$out/Cargo.lock"
    CARGO_TARGET_DIR="$PWD/$out/target" cargo +1.95.0 build -j2 --offline --locked --release \
        --manifest-path "$out/Cargo.toml" -p tikv-jemallocator
    DEPS_DIR="$out/target/release"
fi
jemalloc=("$DEPS_DIR"/deps/libtikv_jemallocator-*.rlib)
native=("$DEPS_DIR"/build/tikv-jemalloc-sys-*/out/lib)
[[ ${#jemalloc[@]} == 1 && ${#native[@]} == 1 ]]
common=(--edition=2021 -C overflow-checks=yes -C opt-level=3 -C embed-bitcode=yes -A dead_code)
python3 -B - "$p" "$out" <<'PY'
from pathlib import Path
import ast
import hashlib
import sys
packet, out = map(Path,sys.argv[1:])
p = packet.parent / 'RE-005-node115-bincode-fork-cross-cgu-identity' / 'verify.py'
source, = [ast.literal_eval(node.value) for node in ast.parse(p.read_text()).body
           if isinstance(node,ast.Assign) and isinstance(node.targets[0],ast.Name)
           and node.targets[0].id == 'BINCODE_FORK_LIB_RS']
if hashlib.sha256(source.encode()).hexdigest() != '7e557bb21555aa45e172148c6cd1301b9365ec900c441c7fd2b7d3d708707ac9':
    raise ValueError('primitive source drift')
(out / 'bincode_fork.rs').write_text(source)
PY
for dir in "$out"/{first,second,implicit}; do
    mkdir -p "$dir"
    flags=()
    if [[ $dir == */implicit ]]; then flags=(--cfg implicit_shrink); fi
    rustc +1.95.0 "${common[@]}" --crate-type=rlib "$out/bincode_fork.rs" --out-dir "$dir"
    libs=("${common[@]}" -C relocation-model=pie -C codegen-units=1 --crate-type=rlib
          --extern bincode_fork="$dir/libbincode_fork.rlib" --out-dir "$dir")
    rustc +1.95.0 "${libs[@]}" "$p/bytes.rs"
    rustc +1.95.0 "${libs[@]}" "${flags[@]}" -L dependency="$dir" --extern bytes="$dir/libbytes.rlib" "$p/read.rs"
    rustc +1.95.0 "${common[@]}" --crate-type=bin --extern read="$dir/libread.rlib" \
        -L dependency="$dir" --extern "tikv_jemallocator=${jemalloc[0]}" \
        -L "dependency=$DEPS_DIR/deps" -L "native=${native[0]}" \
        -C lto=thin -C save-temps --emit=obj,link "$p/main.rs" --out-dir "$dir"
    sha256sum "$dir"/main.{read,bytes}.*.o
    nm -S "$dir"/main.{read,bytes}.*.o | grep -E '4read4(pair|rows)|5bytes5bytes'
    "$dir/main"
done
