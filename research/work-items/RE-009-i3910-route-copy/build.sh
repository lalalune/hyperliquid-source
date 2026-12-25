#!/usr/bin/env bash
# Run at repository root, with a fresh scratch directory as the first argument.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
h=research/work-items/RE-009-i3910-route-release-shape/harness
mkdir "$1"
d=$(cd "$1" && pwd)
mkdir -p "$d/$h/src"
ln -s "$PWD/src" "$d/src"
cp "$h"/Cargo.{toml,lock} "$d/$h/"
cp "$h"/src/{lib,main}.rs "$d/$h/src/"
sha256sum "$h"/src/{lib,main}.rs "$h"/Cargo.{toml,lock}
cp "$here/loaded.rs" "$d/$h/src/"
printf '\npub mod loaded;\n' >> "$d/$h/src/lib.rs"
sed -i '/^    routes::roots();/a\    rt::loaded::check();' "$d/$h/src/main.rs"
export CARGO_BUILD_JOBS=1 RUSTUP_TOOLCHAIN=1.95.0 CARGO_NET_OFFLINE=true
export RUSTFLAGS='-C save-temps -C codegen-units=16' CARGO_TARGET_DIR="$d/target"
rustc -Vv
cargo -V
(cd "$d/$h" && cargo build --release --offline --locked -j1)
"$d/target/release/rt"
python3 -B "$here/object.py" "$d/target/release/deps" "${@:2}" >"$d/compiler.json"
sha256sum "$d/compiler.json"
cmp "$d/compiler.json" "$here/compiler.json"
echo "Clean compiler comparison passed"
