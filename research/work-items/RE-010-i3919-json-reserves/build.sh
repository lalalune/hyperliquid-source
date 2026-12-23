#!/usr/bin/env bash
# Usage: build.sh work/NEW_DIRECTORY, from the repository root.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
base=research/work-items/RE-002-node115-elf-json-struct-readers
out=$1
[[ $out =~ ^work/[A-Za-z0-9_-]+$ ]]
mkdir "$out" "$out/probe"
cp -r "$base"/{src,Cargo.toml,Cargo.lock} "$out/probe/"
sed -i 's@\.\./RE-002-node115-elf-json-small-map@../../../research/work-items/RE-002-node115-elf-json-small-map@' "$out/probe/Cargo.toml"
declare -A roots=(
    [first]='at_1f79e50::Reserves; other_order::Reserves;'
    [second]='at_40fc190::Reserves; other_order::Reserves;'
)
export RUSTFLAGS="-Csymbol-mangling-version=v0" CARGO_INCREMENTAL=0
for kind in first second; do
    file=$out/probe/src/$kind.rs
    cat "$here/$kind.rs" >>"$file"
    ROOTS=${roots[$kind]} perl -pi -e 's/^crate::capture::readers! \{\n/$&$ENV{ROOTS}\n/' "$file"
    features=()
    if [[ $kind == second ]]; then features=(--features second); fi
    # Nothing is linked: the allocator has no definition.
    cargo +1.95.0 rustc -j4 --manifest-path "$out/probe/Cargo.toml" --offline --locked --release --quiet \
        --target-dir "$out/$kind" "${features[@]}" -- -Csave-temps -Clinker=true -Awarnings
    mkdir "$out/$kind/objects"
    for object in "$out/$kind"/release/deps/json_struct_readers-*.rcgu.o; do
        if [[ $object != *no-opt* ]]; then cp "$object" "$out/$kind/objects/"; fi
    done
done
