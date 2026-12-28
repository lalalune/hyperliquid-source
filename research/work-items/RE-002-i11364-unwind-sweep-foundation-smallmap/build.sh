#!/usr/bin/env bash
# Run from the repository root. The last argument must be a fresh scratch directory.
set -euo pipefail
root=$(realpath "${1:?empty work/small-rows.XXXXXXXX directory}")
test "$(dirname "$root")" = "$PWD/work"
test -d "$root" && test -z "$(ls -A "$root")" || exit 1
here=$(dirname "$0")
export CARGO_TARGET_DIR="$root/deps" RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0" CARGO_INCREMENTAL=0
dependencies() {
    cargo +1.95.0 build --manifest-path "research/work-items/RE-001-node115-$1/Cargo.toml" \
        --release --offline --locked --target x86_64-unknown-linux-gnu -j4
}

# Compile the visitor before adding the second harness's serde instantiations.
dependencies spot-orders-27f5810
(
p=research/work-items/RE-001-node115-perp-annotation-27fe5b0
dir=$root/annotation
deps=$root/deps/x86_64-unknown-linux-gnu/release/deps
mkdir -p "$dir"
flags=(+1.95.0 --edition=2021 --target x86_64-unknown-linux-gnu -Copt-level=3 -Coverflow-checks=yes -Csymbol-mangling-version=v0
       -L "dependency=$deps" -L "dependency=$root/deps/release/deps" -L "dependency=$dir" --out-dir "$dir" -Awarnings)
for crate in alt_state_decode small_map serde_json rmp_serde tikv_jemallocator; do
    files=("$deps"/lib"$crate"-*.rlib)
    test "${#files[@]}" = 1
    flags+=(--extern "$crate=${files[0]}")
done
rustc "${flags[@]}" --crate-name map_rows --crate-type rlib -Ccodegen-units=8 --cfg 'feature="map-only"' "$p/src/lib.rs"
rustc "${flags[@]}" -Clinker=/usr/bin/true --crate-name map_rows_bin --crate-type bin -Ccodegen-units=16 -Clto=thin -Csave-temps --extern "map_rows=$dir/libmap_rows.rlib" "$p/src/main.rs"
)
dependencies mempool-map-27cb670
compile() (
p=research/work-items
base=$p/RE-001-node115-foundation-smallmap-content-wave5/small_map/src
rows=$p/RE-001-node115-compact-builders-2da4e70
users=$p/RE-001-node115-user-builders-2da0720
oracle=$p/RE-001-node115-oracle-builder-2da2310
mem=$p/RE-001-node115-mempool-builder-2daa670
anno=$p/RE-001-node115-annotation-builder-2dae0d0
spot=$p/RE-001-foundation-spot-range
dir=$root/$1
mkdir -p "$dir"
deps="$root/deps/x86_64-unknown-linux-gnu/release/deps"
flags=(+1.95.0 --edition=2021 --target x86_64-unknown-linux-gnu -Copt-level=3 -Coverflow-checks=yes -Csymbol-mangling-version=v0
       -L "dependency=$deps" -L "dependency=$root/deps/release/deps" -L "dependency=$dir" --out-dir "$dir" -Awarnings)
sed '/^pub mod de;/d' "$base/lib.rs" >"$dir/lib.rs"
sed 's/pairs.windows(2).any(|w| w\[0\].0 == w\[1\].0)/pairs.array_windows::<2>().any(|[a, b]| a.0 == b.0)/' "$base/build.rs" >"$dir/build.rs"
rustc "${flags[@]}" --crate-type=lib --crate-name=small_map "$dir/lib.rs"
cat "$rows/src/rows.rs" "$users/src/users.rs" "$oracle/src/change.rs" "$anno/row.rs" >"$dir/rows.rs"
sed -n '/^use alt_evm_decode/,$p' "$mem/rows.rs" >>"$dir/rows.rs"
sed -n '/^use alt_state_decode/p;/^struct Point/,/^}/p;/^struct Range/,/^}/p' "$spot/src/lib.rs" |sed '/#\[serde/d;s/^struct /pub struct /' >>"$dir/rows.rs"
cat >>"$dir/rows.rs" <<'RS'
pub fn ranges(v: Vec<(Spot, Option<Range>)>) -> Option<small_map::SmallMap<Spot, Option<Range>>> {
    small_map::build(v)
}
RS
sed '/changes as fn/i\        ranges as fn(_) -> _,\n        pending as fn(_) -> _,\n        annotations as fn(_) -> _,' "$oracle/src/retain.rs" >"$dir/retain.rs"
for crate in alt_state_decode alt_evm_decode alt_evm_primitives tikv_jemallocator; do
    files=("$deps"/lib"$crate"-*.rlib)
    test "${#files[@]}" = 1
    flags+=(--extern "$crate=${files[0]}")
done
opts=(-Csave-temps)
if [ "$1" = s3 ]; then
    rustc "${flags[@]}" "${opts[@]}" --crate-name map_rows --crate-type lib --emit=obj \
        --extern "small_map=$dir/libsmall_map.rlib" -Ccodegen-units=3 "$dir/rows.rs"
    exit 0
fi
if [ "$1" = linked ]; then
    opts+=(-Cllvm-args=-inline-threshold=205)
fi
rustc "${flags[@]}" "${opts[@]}" --crate-name map_rows --crate-type rlib \
    --extern "small_map=$dir/libsmall_map.rlib" -Ccodegen-units=10 "$dir/rows.rs"
rustc "${flags[@]}" "${opts[@]}" --crate-type=bin --extern "map_rows=$dir/libmap_rows.rlib" \
    -Ccodegen-units=4 -Clto=thin -Clinker=/usr/bin/true "$dir/retain.rs"
if [ "$1" = linked ]; then
    rustc "${flags[@]}" -Clto=thin --test "$here/model.rs" --extern "map_rows=$dir/libmap_rows.rlib" \
        --extern "small_map=$dir/libsmall_map.rlib" -o "$dir/tests"
    "$dir/tests" --test-threads=1
fi
)
compile s3
compile link
compile linked
