#!/bin/bash
set -euo pipefail
p=$(dirname "$0")
r=$p/../RE-012-node115-gossip-evm-pair
a=$p/../RE-012-node115-gossip-error-ownership
o=work/brow
mkdir -p "$o"
cp "$a/probe.toml" "$o/Cargo.toml"
cp "$p/probe.lock" "$o/Cargo.lock"
cp "$a/error.rs" "$o/"
cargo +1.95.0 build -j2 --offline --locked --release --manifest-path "$o/Cargo.toml" --target-dir "$o/target" -p tikv-jemallocator
python3 - "$p/../RE-005-node115-bincode-fork-cross-cgu-identity/verify.py" "$o/bincode_fork.rs" <<'PY'
import ast, hashlib, pathlib, sys
src, out = map(pathlib.Path, sys.argv[1:])
code, = [ast.literal_eval(n.value) for n in ast.parse(src.read_text()).body
         if isinstance(n, ast.Assign) and getattr(n.targets[0], 'id', '') == 'BINCODE_FORK_LIB_RS']
if hashlib.sha256(code.encode()).hexdigest() != '7e557bb21555aa45e172148c6cd1301b9365ec900c441c7fd2b7d3d708707ac9':
    raise ValueError('unexpected primitive source')
out.write_text(code)
PY
rustc +1.95.0 -V
rc=(rustc +1.95.0 --edition=2021 -C overflow-checks=yes -C opt-level=3 -C embed-bitcode=yes -A dead_code --out-dir "$o")
"${rc[@]}" --crate-type=rlib "$o/bincode_fork.rs"
lib=(--crate-type=rlib -C relocation-model=pie -C codegen-units=1 --extern bincode_fork="$o/libbincode_fork.rlib")
"${rc[@]}" "${lib[@]}" "$r/bytes.rs"
"${rc[@]}" "${lib[@]}" -L dependency="$o" --extern bytes="$o/libbytes.rlib" "$r/read.rs"
dep=$o/target/release
jem=("$dep"/deps/libtikv_jemallocator-*.rlib)
native=("$dep"/build/tikv-jemalloc-sys-*/out/lib)
[[ ${#jem[@]} == 1 && ${#native[@]} == 1 ]]
"${rc[@]}" --crate-type=bin --extern read="$o/libread.rlib" -L dependency="$o" \
    --extern "tikv_jemallocator=${jem[0]}" -L "dependency=$dep/deps" -L "native=${native[0]}" \
    -C lto=thin -C save-temps --emit=obj,link "$r/main.rs"
"$o/main"
