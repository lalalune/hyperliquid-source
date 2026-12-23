#!/bin/sh
# Unlinked, post-ThinLTO compiler objects only. Requires a new output directory.
set -eu
src="$PWD/research/work-items/RE-005-i3912-seqmap-clones-2/harness/b/src/main.rs"
test -f "$src"
p="$(cd "$(dirname "$0")" && pwd)"
mkdir "$1"
d="$(cd "$1" && pwd)"
mkdir -p "$d/probe/src"
cp "$p/probe/Cargo.toml.in" "$d/probe/Cargo.toml"
cp "$p/probe/Cargo.lock" "$d/probe/"
cp "$p/probe/main.rs" "$d/probe/src/main.rs"
head -89 "$src" > "$d/probe/src/alloc.rs"
export CARGO_BUILD_JOBS=1 CARGO_INCREMENTAL=0 RUSTFLAGS="-Csymbol-mangling-version=v0"
export CARGO_TARGET_DIR="$d/objects"
cd "$d/probe"
cargo +1.95.0 --version
rustc +1.95.0 -vV
for n in 3 5; do
    echo "post-ThinLTO objects, codegen units $n"
    cargo +1.95.0 rustc --offline --locked --release --target x86_64-unknown-linux-gnu --quiet --         -Csave-temps -Clinker=true -Ccodegen-units="$n"
done
