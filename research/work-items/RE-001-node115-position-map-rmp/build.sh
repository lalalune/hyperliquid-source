#!/bin/bash
set -eu
p=$(dirname "$0")
harness=research/work-items/RE-006-node115-orderbook-twap-writers/harness
cargo +1.95.0 build --manifest-path "$harness/Cargo.toml" --target-dir "$1" --release --locked --offline -j2
d=$1/release/deps
out=$1/rmp-key
mkdir -p "$out"
cp src/node-runtime/vendor/rmp-serde-1.3.0/README.md "$out/"
cp -RT src/node-runtime/vendor/rmp-serde-1.3.0/src "$out/src"
# Keep the named-key write separate from the generic value operation.
python3 - "$out/src/encode.rs" <<'PYTHON'
import sys
from pathlib import Path
path = Path(sys.argv[1])
s = path.read_text()
prefix = "impl<'a, W: Write + 'a, C: SerializerConfig> "
start = s.index(prefix + "SerializeStruct for")
i = s.index("        if self.se.config.is_named {", start)
j = s.index("        value.serialize", i)
helper = prefix + '''Compound<'a, W, C> {
    #[inline]
    fn key(&mut self, key: &str) -> Result<(), Error> {
''' + s[i:j] + '''        Ok(())
    }
}
'''
path.write_text(s[:start] + helper + s[start:i] + "        self.key(key)?;\n" + s[j:])
PYTHON
args=()
for lib in serde byteorder rmp; do
    files=("$d"/lib"$lib"-*.rlib)
    test "${#files[@]}" = 1
    args+=(--extern "$lib=${files[0]}")
done
rustc +1.95.0 -O --edition=2021 --crate-name rmp_serde --crate-type=rlib -Coverflow-checks=yes "$out/src/lib.rs" --out-dir "$out" -L "dependency=$d" "${args[@]}"
args=(--extern "rmp_serde=$out/librmp_serde.rlib")
for lib in serde rmp tikv_jemallocator; do
    files=("$d"/lib"$lib"-*.rlib)
    test "${#files[@]}" = 1
    args+=(--extern "$lib=${files[0]}")
done
out=$1/fkeys
mkdir -p "$out"
rustc +1.95.0 --edition=2021 -O -Coverflow-checks=yes -Ccodegen-units=6 -Cllvm-args=-import-instr-limit=100 \
    -Cllvm-args=-threads=2 -Csave-temps -Clto=thin -Clinker=true --out-dir "$out" -L "dependency=$d" "${args[@]}" --crate-name replies "$p/replies.rs"
