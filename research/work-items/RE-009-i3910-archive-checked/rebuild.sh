#!/usr/bin/env bash
# Rebuild the independent model and two small source controls. Never run the captured node.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../../.." && pwd)
cd "$root"
mkdir -p work
tmp=$(mktemp -d "$root/work/checked.XXXXXXXX")
trap 'rm -rf "$tmp"' EXIT
export CARGO_NET_OFFLINE=true
export CARGO_BUILD_JOBS=1
export CARGO_TARGET_DIR="${CHECKED_TARGET_DIR:-$tmp/cargo}"
export CHECKED_VECTORS="$tmp/vectors.tsv"
src=src/node115-db/archive-block
rustc +1.95.0 -vV
cargo +1.95.0 --version
sha256sum "$src/Cargo.toml" "$src/Cargo.lock" "$src/checked.rs" "$src/wire.rs"
cargo +1.95.0 build --release --offline --locked --manifest-path "$src/Cargo.toml" \
    >"$tmp/cargo.log" 2>&1 || { cat "$tmp/cargo.log"; exit 1; }
deps="$CARGO_TARGET_DIR/release/deps"
rust=(rustc +1.95.0 --edition=2024 -C opt-level=3 -C overflow-checks=yes -L "dependency=$deps")
for name in alloy_consensus alloy_primitives alloy_eips once_cell node115_archive_block; do
    files=("$deps"/lib"$name"-*.rlib)
    [[ ${#files[@]} -eq 1 && -f ${files[0]} ]] || { echo "need one rlib for $name"; exit 1; }
    rust+=(--extern "$name=${files[0]}")
done
"${rust[@]}" --crate-type=rlib --crate-name=checked "$here/model.rs" \
    --emit="obj=$tmp/admit.o,link=$tmp/libchecked.rlib"
python3 -B "$here/verify.py" --vectors > "$CHECKED_VECTORS"
"${rust[@]}" --test "$here/tests.rs" --extern "checked=$tmp/libchecked.rlib" -o "$tmp/tests"
"$tmp/tests" --test-threads=1 --nocapture
# Pair a wrong error tag with a semantically equal one-line Option comparison.
sed 's/EvmBlockHashMismatch = 357/EvmBlockHashMismatch = 358/' "$here/model.rs" > "$tmp/wrong_tag.rs"
sed '/if header.withdrawals_root.is_none()/,/^            }$/c\
            header.withdrawals_root != expected' "$here/model.rs" > "$tmp/short.rs"
for variant in wrong_tag short; do
    "${rust[@]}" --crate-type=rlib --crate-name=checked \
        "$tmp/$variant.rs" --emit="obj=$tmp/$variant.o"
done
python3 -B "$here/verify.py" --build "$tmp" "$@"
python3 -B "$here/link_drops.py" --object "$tmp/admit.o" "$@"
