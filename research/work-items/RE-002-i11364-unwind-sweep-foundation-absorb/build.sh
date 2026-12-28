#!/usr/bin/env bash
# Compile only the local layout models. No ELF from the node is linked or run.
set -euo pipefail
packet=$(realpath "$(dirname "$0")")
cd "$(git rev-parse --show-toplevel)"
h=research/work-items/RE-001-node115-l1map-absorb/harness
out=$(realpath -m "${1:?pass a fresh output directory}")
mkdir "$out"
target=x86_64-unknown-linux-gnu
export CARGO_INCREMENTAL=0
cargo +1.95.0 rustc --locked --offline --release --manifest-path "$h/Cargo.toml" \
    -p l1map_absorb --target "$target" --target-dir "$out/deps" -- -Csymbol-mangling-version=v0 -Clinker=true
deps=$out/deps/$target/release/deps
lib() {
    local paths=("$deps"/lib"$1"-*.rlib)
    [[ ${#paths[@]} == 1 && -f ${paths[0]} ]] || exit 1
    printf '%s' "${paths[0]}"
}
args=(+1.95.0 --edition=2021 --target "$target" -Copt-level=3 -Coverflow-checks=yes
      -Csymbol-mangling-version=v0 -Ccodegen-units=9)
for model in rows direct retained; do
    p=$out/$model
    mkdir -p "$p/l1_map"
    cp "$h/b/src/l1_map/entry.rs" "$p/l1_map/"
    cp "$h/b/src/lib.rs" "$p/"
    cp "$h/src/main.rs" "$p/main.rs"
    cp "$h/b/src/l1_map/mod.rs" "$p/l1_map/mod.rs"
    if [[ $model == rows ]]; then
        sed -i 's/std::mem::take(rows).into_iter().collect()/Rows(std::mem::take(rows).into_iter()).collect()/' "$p/l1_map/mod.rs"
        cat "$packet/rows.rs" >>"$p/l1_map/mod.rs"
    elif [[ $model == retained ]]; then
        sed -i '/^fn main() {/a\    black_box(<base::l1_map::IntoIter<Input,Outcome> as Iterator>::next as *const ());' "$p/main.rs"
    fi
    rustc "${args[@]}" --crate-name base --crate-type rlib --remap-path-prefix="$p=base/src" \
        "$p/lib.rs" -o "$p/libbase.rlib"
    rustc "${args[@]}" --crate-name l1map_absorb -Clto=thin --emit=obj -Ldependency="$deps" \
        --extern "bytes=$(lib bytes)" --extern "tikv_jemallocator=$(lib tikv_jemallocator)" \
        --extern "base=$p/libbase.rlib" --out-dir "$p" "$p/main.rs"
done
# Exercise just the Rust models, using the system allocator for the test binaries.
for model in rows direct; do
    p=$out/$model
    sed '/^#\[global_allocator\]/,+1d' "$p/main.rs" >"$p/tests.rs"
    cat "$packet/behavior.rs" >>"$p/tests.rs"
    rustc "${args[@]}" --test "$p/tests.rs" -Ldependency="$deps" --extern "base=$p/libbase.rlib" \
        --extern "bytes=$(lib bytes)" -o "$p/tests"
    echo "Behavior tests for $model"
    "$p/tests" --test-threads=1
done
