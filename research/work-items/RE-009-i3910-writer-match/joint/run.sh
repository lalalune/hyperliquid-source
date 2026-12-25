#!/usr/bin/env bash
set -euo pipefail
p=research/work-items
q="$p/RE-009-i3910-writer-match/joint"
probe="$p/RE-009-i3910-storage-dec24-row-writes"
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  artifacts/node/115/hl-node" | sha256sum -c -
(cd "$probe" && sha256sum -c MANIFEST.sha256)
rustc +1.95.0 -Vv
python3 -B -c 'import platform,capstone,elftools; print("Python",platform.python_version(),"Capstone",capstone.__version__,"pyelftools",elftools.__version__)'
[[ "$1" =~ ^work/[a-zA-Z0-9_-]+$ ]]
mkdir -p work
export CARGO_BUILD_JOBS=1 CARGO_INCREMENTAL=0
unset RUSTFLAGS CARGO_ENCODED_RUSTFLAGS
w=$(realpath "${1:?work/name}")
mkdir "$w" "$w/rocks"
cp -r "$p/RE-009-node115-db-table-delete"/{src,rocks-sys,Cargo.toml} "$w/rocks/"
sed -i -e '/^revm-bytecode/d;/^alloy-primitives/d;/^base64/d;/^tikv-jemallocator/d' \
    -e 's/1\.0\.230/1.0.228/' "$w/rocks/Cargo.toml"
cp "$p/RE-009-i3910-open-pair/deps.lock" "$w/rocks/Cargo.lock"
RUSTFLAGS="-Cembed-bitcode=yes -Coverflow-checks=yes -Csymbol-mangling-version=v0 -Awarnings" \
  cargo +1.95.0 build --quiet --offline --locked --release -j1 --target-dir "$w/target" \
  --manifest-path "$w/rocks/Cargo.toml" -p rocksdb
mkdir "$w/home"
CARGO_HOME="$w/home" RUSTFLAGS="-Csymbol-mangling-version=v0 -Awarnings" \
    cargo +1.95.0 build --offline --locked --release -j1 --quiet --target-dir "$w/serializer" \
    --manifest-path "$probe/harness/Cargo.toml"
test ! -e "$w/home/registry"
for v in typed reverse erased threshold; do
    bash "$q/compile.sh" "$w" "$v"
done
python3 -B "$q/check_joint.py" "$1"
