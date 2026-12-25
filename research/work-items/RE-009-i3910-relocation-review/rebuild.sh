#!/usr/bin/env bash
# Optional Linux re-extraction. Run at repository root. All newly generated
# files (including the Cargo lock refresh) are in the supplied scratch parent.
set -euo pipefail
packet=$(cd "$(dirname "$0")" && pwd)
repo=$PWD
mkdir -p "${1:?pass a scratch directory}"
dest=$(mktemp -d "$(cd "$1" && pwd)/review.XXXXXXXX")
echo "fresh output $dest"
base=research/work-items
f=$base/RE-009-i3910-evm-hub-owners
g=$base/RE-015-node115-db-hub-dir/harness
d=$base/RE-009-node115-owned-dir-lifetime
ln -s "$repo/src" "$dest/src"
mkdir -p "$dest/$f" "$dest/$g" "$dest/$d"
cp "$f"/{Cargo.toml,Cargo.lock,main.rs,lib.rs} "$dest/$f"
cp -R "$f"/{owner,registry} "$dest/$f"
cp -R "$g"/{Cargo.toml,Cargo.lock,hub,gc,app} "$dest/$g"
cp "$d/registry.rs" "$dest/$d"
for study in RE-009-node115-storage-abci-logic-byte-matches RE-009-node115-db-cgu-logic-byte-matches \
             RE-009-node115-close23-storage-proof RE-001-node115-first-party-debug-wave1-census \
             RE-009-i3910-storage-dec24-shell-files; do
    ln -s "$repo/$base/$study" "$dest/$base/$study"
done
cd "$dest"
export RUSTUP_TOOLCHAIN=1.95.0 CARGO_BUILD_JOBS=1 CARGO_NET_OFFLINE=true PYTHONDONTWRITEBYTECODE=1
export CARGO_TARGET_DIR="$dest/target"
rustc +1.95.0 -Vv
cargo +1.95.0 -V
gcc-13 -dumpfullversion
sha256sum -c "$packet/source-inputs.sha256"
# The original evm-hub-owners lock predates the shlex 1.3.0 dependency.
# Only permit the recorded offline resolution in this private copy.
cargo +1.95.0 metadata --offline --manifest-path "$f/Cargo.toml" --format-version 1 >metadata.json
echo "ec9307d1c384d93c75d7d4b74fa31e324f2e0d8d553af641d022d2c6e41231d9  $f/Cargo.lock" |sha256sum -c -
(
    export RUSTFLAGS="-C save-temps -C link-arg=-Wl,--emit-relocs"
    cargo +1.95.0 build --offline --locked --release -j1 --manifest-path "$g/Cargo.toml"
    CC=gcc-13 cargo +1.95.0 build --offline --locked --release -j1 --manifest-path "$f/Cargo.toml"
)
python3 -B "$packet/capture.py" pair
for mode in storage-abci db-cgu display; do python3 -B "$packet/capture.py" "$mode"; done
sh "$packet/literals.sh"
sh "$packet/shell.sh"
for mode in literals literal-control shell; do python3 -B "$packet/capture.py" "$mode" --extract-only; done
python3 -B "$packet/compare_captures.py"
