#!/usr/bin/env bash
# RE-001 #3906 and RE-002 #11364. Offline objects only, no reader or node runs.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
packet=research/work-items/RE-002-i11364-unwind-sweep-foundation-user-rows
src=research/work-items/RE-001-node115-l1map-hinted-user-rows/harness
mkdir -p work
root=$(mktemp -d "${TMPDIR:-$PWD/work}/market-rows.XXXXXXXX")
echo "$root"
export CARGO_INCREMENTAL=0
cargo +1.95.0 rustc --release --offline --locked --manifest-path "$src/Cargo.toml" \
    --target-dir "$root" -j3 --config profile.release.package.user_rows.codegen-units=8 \
    --features 'user_rows/md user_rows/fg user_rows/c2 user_rows/perp user_rows/spot user_rows/d1 user_rows/d2 user_rows/d3' \
    -- -Clinker=true
deps=$root/release/deps
common=(--edition=2021 -Copt-level=3 -Coverflow-checks=y -Ldependency="$deps" -Awarnings)
libs=()
for lib in serde family_b state_map_b rmp_serde tikv_jemallocator; do
    paths=("$deps"/lib"$lib"-*.rlib)
    [[ ${#paths[@]} = 1 && -f "${paths[0]}" ]]
    if [[ $lib == tikv_jemallocator ]]; then
        jem=${paths[0]}
    else
        libs+=(--extern "$lib=${paths[0]}")
    fi
done
for model in both v3 v4; do
    dst=$root/$model
    mkdir "$dst"
    cfg=()
    for feature in md fg c2 d1 d2 d3 perp spot; do
        cfg+=(--cfg "feature=\"$feature\"")
    done
    if [[ $model != both ]]; then cfg+=(--cfg "feature=\"$model\""); fi
    rustc +1.95.0 "${common[@]}" --crate-type=rlib --crate-name=user_rows -Cembed-bitcode=y \
        -Ccodegen-units=8 "${libs[@]}" "${cfg[@]}" "$src/r/src/lib.rs" --out-dir "$dst"
    rustc +1.95.0 "${common[@]}" -Ccodegen-units=16 -Clto=thin -Csave-temps -Clinker=true \
        -Csymbol-mangling-version=v0 --crate-name=l1map_hinted_user_rows \
        --extern "user_rows=$dst/libuser_rows.rlib" --extern "tikv_jemallocator=$jem" \
        "$src/src/main.rs" --out-dir "$dst"
done
python3 -B "$packet/replay.py" --objects "$root" "$@"
