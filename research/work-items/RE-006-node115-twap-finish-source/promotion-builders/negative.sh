set -eu
src="$(dirname "$0")/../tree-promotion"
mkdir -p "$1/control"
cp "$src"/{Cargo.lock,Cargo.toml,main.rs} "$1/control/"
sed -e '/^use std/a #[repr(u8)] pub enum Tag { A, B, C }' -e 's/pub bool/pub Tag/' "$src/tree.rs" >"$1/control/tree.rs"
cargo rustc --offline --locked --release --manifest-path "$1/control/Cargo.toml" \
    --target-dir "$1/negative" -j4 --bin promote -- -Csave-temps
