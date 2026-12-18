#!/bin/bash
set -eu
p=$(dirname "$0")
out=$1
deps=$2
old=research/work-items/RE-001-node115-consensus-timeout-chain
mkdir -p "$out"
python3 - "$old/tasks.rs" "$p/reader.rs" "$out/tasks.rs" <<'PY'
import sys
from pathlib import Path
original, reader, output = map(Path, sys.argv[1:])
src = original.read_text()
src = src[:src.index("struct Clear")] + src[src.index("struct Timer"):]
src = src[:src.index("#[repr(C)]\nstruct Payload")] + reader.read_text() + src[src.index("#[repr(C)]\nstruct Links"):]
src = src.replace("    fn receive(s: &Stream) -> Reader<0>;\n", "").replace("unsafe { receive(&s) }.await;", "receive().await;")
output.write_text(src)
PY
reader=research/work-items/RE-012-node115-file-mod-time-tracker/harness
RUSTFLAGS='-C save-temps' cargo +1.95.0 build --locked --offline --release -j2 \
    --manifest-path "$reader/Cargo.toml" --features serde_json/unbounded_depth --target-dir "$deps/reader"
lib="$deps/reader/release/deps"
jem=("$lib"/libtikv_jemallocator-*.rlib)
test "${#jem[@]}" = 1
mkdir -p "$out"
flags=(+1.95.0 --edition=2024 -O -Ccodegen-units=1 -Coverflow-checks=yes)
rustc "${flags[@]}" --crate-type=rlib research/work-items/RE-001-node115-connection-captures/shared.rs --out-dir "$out"
h=research/work-items/RE-001-node115-foundation-blocking
CARGO_PROFILE_RELEASE_CODEGEN_UNITS=64 cargo +1.95.0 build --locked --offline --release -j2 \
    --manifest-path "$h/Cargo.toml" --target-dir "$deps/tokio"
t=$deps/tokio/release/deps
tokio=("$t"/libtokio-*.rlib)
test "${#tokio[@]}" = 1

rustc "${flags[@]}" --crate-type=rlib "$old/named.rs" --out-dir "$out"
args=(+1.95.0 --edition=2024 -O -Coverflow-checks=yes --extern named="$out/libnamed.rlib" --extern shared="$out/libshared.rlib"
    --extern "tokio=${tokio[0]}" -L "dependency=$t" --extern "tikv_jemallocator=${jem[0]}"
    -L "dependency=$lib" --crate-name tasks -)
for mode in normal split plain may_unwind; do
    rustc "${args[@]}" -Ccodegen-units=1 --crate-type=staticlib --cfg "$mode" --emit=obj -o "$out/$mode.o" < "$out/tasks.rs"
done
mkdir -p "$out/loaded"
rustc "${flags[@]}" --crate-type=rlib research/work-items/RE-008-node115-consensus-identity-batch-16/source/messages.rs --out-dir "$out"
rustc "${args[@]}" --cfg loaded --extern messages="$out/libmessages.rlib" \
    --crate-type=cdylib -Clto=thin -Ccodegen-units=4 -Csave-temps --out-dir "$out/loaded" < "$out/tasks.rs"
