#!/usr/bin/env bash
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
packet=$(realpath "$(dirname "$0")")
visitors="$packet/../RE-002-i11364-unwind-sweep-foundation-map-visitors"
text="$packet/../RE-001-node115-alt-hinted-string-rows-5981140"
mkdir -p work
out=$(mktemp -d "${1:-$PWD/work}/rows.XXXXXXXX")
echo "$out"
export CARGO_HOME="$out/cargo" CARGO_INCREMENTAL=0 HLM_TARGET="$out/target"
python3 -B "$text/verify.py" --rebuild --controls
dep="$HLM_TARGET/${text##*/}/main/release/deps"
flags=(--edition=2021 -Coverflow-checks=yes -Copt-level=3 -Csymbol-mangling-version=v0 -Ldependency="$dep")
for lib in serde rows map rmp_serde tikv_jemallocator; do
    libs=("$dep"/lib"$lib"-*.rlib)
    [[ ${#libs[@]} = 1 && -f "${libs[0]}" ]]
    flags+=(--extern "$lib=${libs[0]}")
done
for units in 8 16; do
    mkdir "$out/$units"
    rustc +1.95.0 "${flags[@]}" -Clto=thin -Csave-temps -Clinker=true --crate-name hinted_string_rows \
        -Ccodegen-units="$units" --out-dir "$out/$units" "$text/harness/src/main.rs"
done

bash "$visitors/build.sh" "$out" | tee "$out/visitors.log"
dep="$(head -1 "$out/visitors.log")"
flags=(-Copt-level=3 -Coverflow-checks=y -Csymbol-mangling-version=v0)
deps=(--extern "rowlib=$dep/librowlib.rlib" -Ldependency="$dep/target/release/deps")
for lib in serde tikv_jemallocator alt_state_decode rmp_serde; do
    libs=("$dep"/target/release/deps/lib"$lib"-*.rlib)
    [[ ${#libs[@]} = 1 && -f "${libs[0]}" ]]
    deps+=(--extern "$lib=${libs[0]}")
done
for mode in direct staged; do
    dir="$out/$mode"
    mkdir "$dir"
    cp src/node115-base/src/l1_map.rs "$dir/"
    source=src/node115-base/src/l1_map_read.rs
    if [[ "$mode" == staged ]]; then
        # Repeat the earlier optional-row experiment on a temporary source copy.
        sed 's/while let Some(row) = next()? {/loop { let opt = next()?.map(|row| Some(row)).flatten(); let Some(row) = opt.map_or(None, Some) else { break };/' \
            "$source" >"$dir/l1_map_read.rs"
    else
        cp "$source" "$dir/l1_map_read.rs"
    fi
    echo 'pub mod l1_map; mod l1_map_read; pub use l1_map::L1Map;' >"$dir/maps.rs"
    rustc +1.95.0 --edition=2024 "${flags[@]}" --crate-name maps --crate-type=rlib --out-dir "$dir" "$dir/maps.rs"
    options=(--edition=2021 "${flags[@]}" "${deps[@]}" --extern "maps=$dir/libmaps.rlib")
    rustc +1.95.0 "${options[@]}" -Clto=thin -Ccodegen-units=16 -Cllvm-args=-threads=2 \
        --emit=obj --out-dir "$dir" "$packet/read.rs"
    rustc +1.95.0 "${options[@]}" --test "$packet/read.rs" -o "$dir/check"
    "$dir/check"
done
python3 -B "$packet/replay.py" --objects "$out"
