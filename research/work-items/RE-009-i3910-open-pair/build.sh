#!/usr/bin/env bash
# Run from the repository root on x86-64 Linux with a fresh work/<name>.
set -euo pipefail
p=$(cd "$(dirname "$0")" && pwd)
out=${1:?work/name}
[[ "$out" =~ ^work/[a-zA-Z0-9_-]+$ ]]
mkdir -p work
mkdir "$out"
export PROBE_DIR="$PWD/$out"
w=$PROBE_DIR
prior=research/work-items
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  artifacts/node/115/hl-node" | sha256sum -c -
rustc +1.95.0 -Vv
python3 -c 'import platform,capstone,elftools; print("Python",platform.python_version(),"Capstone",capstone.__version__,"pyelftools",elftools.__version__)'
ar --version | head -1
mkdir "$w/probe"
# Reuse the existing header-only librocksdb-sys projection. Only build
# required library targets, with the offline serde version pinned in deps.lock.
cp -r "$prior/RE-009-node115-db-table-delete"/{src,rocks-sys,Cargo.toml} "$w/probe/"
sed -i -e '/^revm-bytecode/d;/^alloy-primitives/d;/^base64/d;/^tikv-jemallocator/d' \
    -e 's/1\.0\.230/1.0.228/' "$w/probe/Cargo.toml"
cp "$p/deps.lock" "$w/probe/Cargo.lock"
export RUSTFLAGS="-Cembed-bitcode=yes -Coverflow-checks=yes"
cargo +1.95.0 build --locked --offline --release -j1 --target-dir "$w/chrono" \
    --manifest-path "$prior/RE-004-node115-schedule-request/Cargo.toml" -p chrono
cargo +1.95.0 build --locked --offline --release -j1 --target-dir "$w/target" \
    --manifest-path "$w/probe/Cargo.toml" -p rocksdb -p serde -p rmp-serde
sed '/^use std::io/,$d' "$prior/RE-009-node115-abci-root-node-drop/probe.rs" >"$w/allocator.rs"
cp "$prior/RE-009-i3910-vacant-scan/rule.rs" "$p/probe.rs" "$p/harness.rs" "$w/"
(
    cd "$w"
    echo "42d7d96cf1d5ebbc747b37ff7c507a649a73abf6274a961bf118a896fcb7f38a  allocator.rs" | sha256sum -c -
    echo "a06c331fe8c70a44afa76793bf8ec5b463de12b746de1bd6c6325993e1a34227  rule.rs" | sha256sum -c -
)
d=$w/target/release/deps
c=$w/chrono/release/deps
flags=(--edition 2021 -Copt-level=3 -Coverflow-checks=yes -Ccodegen-units=16
       -Cllvm-args=-threads=1 -Cllvm-args=-jump-threading-threshold=4 -Clto=thin
       -Ldependency="$d" -Ldependency="$c" --extern chrono="$(echo "$c"/libchrono-*.rlib)")
for lib in serde rmp_serde rmp; do
    flags+=(--extern "$lib=$(echo "$d"/lib$lib-*.rlib)")
done
for trial in a b; do
    mkdir "$w/$trial"
    rustc +1.95.0 "${flags[@]}" --extern rocksdb="$(echo "$d"/librocksdb-*.rlib)" \
        --crate-name archive --crate-type staticlib "$w/probe.rs" -o "$w/$trial/probe.a"
    (
        cd "$w/$trial"
        mapfile -t objects < <(ar t probe.a | grep -E '^probe\.archive\..*rcgu.o$')
        test "${#objects[@]}" -gt 0
        ar x probe.a "${objects[@]}"
    )
done
rustc +1.95.0 "${flags[@]}" --crate-name archive --test "$w/probe.rs" -o "$w/tests"
python3 -B "$p/verify.py" "$w" --cases
"$w/tests" --test-threads=1
python3 -B "$p/compare.py" "$w"
python3 -B "$p/verify.py" "$w"
cmp "$w/objects.tsv" "$w/target.tsv"
cmp "$w/rust.tsv" "$w/target.tsv"
paste "$w/cases.tsv" "$w/target.tsv" >"$w/traces.tsv"
