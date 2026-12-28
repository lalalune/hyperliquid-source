#!/usr/bin/env bash
# From the repository root. Build only compiler objects and the dependencies' build scripts.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
mkdir -p work
out=$(mktemp -d "${TMPDIR:-work}/map-operands.XXXXXXXX")
echo "$out"
src=research/work-items
base=RE-002-node115-elf-json-small-map
waves=("$base" RE-001-node115-foundation-small-map-json-wave{2,3,4})
export CARGO_BUILD_JOBS=4
export CARGO_ENCODED_RUSTFLAGS="-Csymbol-mangling-version=v0"$'\x1f'"--remap-path-prefix=$PWD/src/global-constants/vendor/serde_json-1.0.152=/home/ubuntu/hl/code_Mainnet/z_vendor/serde_json"
for name in "${waves[@]}"; do
    cp -r "$src/$name" "$out/$name"
    # Change the JSON dependency only in the scratch copies. Wave four uses the first library.
    find "$out/$name" -name Cargo.toml -exec sed -i \
        -e "s|[.][.]/[.][.]/[.][.]/src/|$PWD/src/|g" \
        -e 's|node-runtime/vendor/serde_json-1.0.154|global-constants/vendor/serde_json-1.0.152|g' \
        -e 's|1\.0\.154|1.0.152|g' {} +
    cargo +1.95.0 update --offline --manifest-path "$out/$name/Cargo.toml" -p serde_json --precise 1.0.152
    sed 's/^version = "1\.0\.154"$/version = "1.0.152"/' "$src/$name/Cargo.lock" | cmp - "$out/$name/Cargo.lock"
done
# Wave four uses additional readers to influence how ThinLTO groups the tree helpers.
# Use 38 readers for the four-unit builds. Keep the original 40 for the six-unit build.
four="$out/${waves[3]}"
cp "$four/src/main.rs" "$four/forty.rs"
sed -i '/^pad! /s/ 39 40 }/ }/' "$four/src/main.rs"
sed -i '/^build value_split /i cp "$here/forty.rs" "$here/src/main.rs"' "$four/build.sh"
for i in 0 1 2 3; do
    dest=buildmap
    if ((i)); then dest+=$((i+1)); fi
    bash "$out/${waves[$i]}/build.sh" "$out/$dest"
done
if [[ ${1:-} == --control ]]; then
    shift
    export CARGO_ENCODED_RUSTFLAGS="-Csymbol-mangling-version=v0"$'\x1f'"--remap-path-prefix=$PWD/src/node-runtime/vendor/serde_json-1.0.154=/home/ubuntu/hl/code_Mainnet/z_vendor/serde_json"
    for i in 0 1 2 3; do
        dest=buildmap
        if ((i)); then dest+=$((i+1)); fi
        bash "$src/${waves[$i]}/build.sh" "$out/control/$dest"
    done
    set -- --control "$out/control" "$@"
fi
python3 -B "$here/replay.py" --objects "$out" "$@"
