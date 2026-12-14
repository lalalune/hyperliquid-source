#!/usr/bin/env bash
# Build only project-authored probes. The produced driver is never executed.
set -euo pipefail
out=${1:?pass a fresh scratch directory under work/}
deps=${2:-$out/dependencies}
case "$out" in work/*) ;; *) exit 2 ;; esac
test ! -e "$out"
mkdir -p "$out"
p=research/work-items/RE-001-node115-foundation-lock-scopes
w=research/work-items/RE-001-node115-foundation-lock-worker
src=src/node115-base/src
if [[ $# == 1 ]]; then
    for pair in rate:occurrences rayon:pool; do
        CARGO_TARGET_DIR="$PWD/$deps/${pair%:*}" cargo +1.95.0 build --release --offline --locked -j2 \
            --manifest-path "research/work-items/RE-001-node115-foundation-${pair#*:}/Cargo.toml"
    done
fi
deps=$(realpath "$deps")
d=$deps/rate/release/deps
r=$deps/rayon/release/deps
rustc +1.95.0 -Vv
mkdir -p "$out/$p" "$out/$w" "$out/$src/occurrences"
cp "$w/lib.rs" "$out/$w/"
cp "$p/driver.rs" "$out/$p/"
cp "$src/occurrences/count.rs" "$out/$src/occurrences/"
cp "$src/limited_display.rs" "$out/$src/"
# Only the scope implementation and the types it uses. Exclude the separate
# diagnostic adapters below the implementation in both probes.
sed '/The Debug vtables/,$d' "$src/lock_id.rs" > "$out/generic.rs"
(
    cd "$out"
    for variant in generic concrete; do
        if [[ $variant == generic ]]; then
            cp generic.rs "$src/lock_id.rs"
        else
            sed -e 's/struct LockLocation<Id = LockIdentity>/struct LockLocation/' \
                -e 's/pub id: Id,/pub id: LockIdentity,/' \
                -e 's/LockLocation<Id>/LockLocation/g' generic.rs > "$src/lock_id.rs"
        fi
        mkdir "$variant"
        flags=(--edition=2024 -C opt-level=3 -C overflow-checks=yes -C save-temps
               --out-dir "$variant" -L "dependency=$d" -L "dependency=$r")
        rustc +1.95.0 --crate-name rate --crate-type rlib "${flags[@]}" -C codegen-units=16 \
            -C embed-bitcode=yes -C relocation-model=pic \
            --extern "parking_lot=$(echo "$d"/libparking_lot-*.rlib)" \
            --extern "rustc_hash=$(echo "$d"/librustc_hash-*.rlib)" \
            --extern "tikv_jemallocator=$(echo "$d"/libtikv_jemallocator-*.rlib)" "$w/lib.rs"
        rustc +1.95.0 --crate-name driver "${flags[@]}" -C codegen-units=2 -C lto=thin \
            --extern "rayon_core=$(echo "$r"/librayon_core-*.rlib)" \
            --extern "rate=$variant/librate.rlib" "$p/driver.rs"
    done
)
