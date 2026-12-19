#!/usr/bin/env bash
# Use the existing builder's licensed source, manifests, profiles and lockfile.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
base=$here/../RE-012-node115-rw-tracking-ctor
out=$1
mkdir -p "$out"
mkdir "$out/probe"
cp -R "$base"/{boundary,model,src,Cargo.lock,Cargo.toml} "$out/probe/"
# Preserve the existing vendored dependency when relocating the workspace.
rel=$(realpath --relative-to="$out/probe/model" "$here/../../../src")
sed -i "s|../../../../src/|$rel/|" "$out/probe/model/Cargo.toml"
cat "$here/guard.rs" >> "$out/probe/boundary/src/lib.rs"
cp "$here/lock.rs" "$out/probe/src/main.rs"
cd "$out"
export CARGO_TARGET_DIR="$PWD/target"
export RUSTFLAGS='-C link-arg=-Wl,--emit-relocs'
build() {
    cargo +1.95.0 build --manifest-path probe/Cargo.toml --release --locked --offline -j 4
    cp target/release/rw-tracking "$1"
}
build regular
# Swap declaration order while retaining the compile-time offset assertions.
python3 - <<'PY'
from pathlib import Path
p = Path("probe/src/main.rs")
s = p.read_text()
a, b = "    state: State,\n", "    header: Header,\n"
assert s.count(a + b) == 1
p.write_text(s.replace(a + b, b + a))
PY
build reversed
cp "$here/lock.rs" probe/src/main.rs
