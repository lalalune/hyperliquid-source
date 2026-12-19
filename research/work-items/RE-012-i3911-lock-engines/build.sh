#!/usr/bin/env bash
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
base=$here/../RE-012-node115-rw-tracking-ctor
lock=$here/../RE-012-i3911-lock-drop
out=$1
mkdir -p "$out"
mkdir "$out/probe"
cp -R "$base"/{boundary,model,src,Cargo.lock,Cargo.toml} "$out/probe/"
rel=$(realpath --relative-to="$out/probe/model" "$here/../../../src")
sed -i "s|\.\./\.\./\.\./\.\./src/|$rel/|" "$out/probe/model/Cargo.toml"
cat "$lock/guard.rs" "$here/shared.rs" >> "$out/probe/boundary/src/lib.rs"
echo 'pub use parking_lot::RwLock;' >> "$out/probe/model/src/lib.rs"
cd "$out"
python3 - "$lock/lock.rs" <<'PY'
import sys
from pathlib import Path
s = Path(sys.argv[1]).read_text()
s = s[:s.index('// Opaque')] + 'include!("engine.rs");\n' + s[s.index('pub struct Observer'):]
s = s[:s.index('impl Drop for State')] + s[s.index('impl Drop for Observer'):]
s = s.replace('fn main() {', '''fn main() {
    black_box(drop_in_place::<Slow> as *const ());
    black_box(drop_in_place::<State> as *const ());
    black_box(boundary::release_shared as *const ());''')
Path('probe/src/main.rs').write_text(s)
PY
export CARGO_TARGET_DIR="$PWD/target"
export RUSTFLAGS='-C link-arg=-Wl,--emit-relocs'
build() {
    cargo +1.95.0 build --manifest-path probe/Cargo.toml --release --locked --offline -j 4
    cp target/release/rw-tracking "$1"
}
cp "$here/engine.rs" probe/src/
build regular
# Exchange the heap extents, retaining the pointer layouts and call order.
sed 's/0x4e38/SWAP/g;s/0x42c8/0x4e38/g;s/SWAP/0x42c8/g' "$here/engine.rs" >probe/src/engine.rs
build exchanged
cp "$here/engine.rs" probe/src/
