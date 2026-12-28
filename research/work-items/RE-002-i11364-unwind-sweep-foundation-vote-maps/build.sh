#!/usr/bin/env bash
# RE-001 #3906 and RE-002 #11364. Offline Linux x86-64 Rust object generation.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
p=research/work-items
packet=$p/RE-002-i11364-unwind-sweep-foundation-vote-maps
vote=$p/RE-001-node115-vote-map-from-unique
eq=$p/RE-005-node115-outcome-eq-units
entry=$PWD/$p/RE-001-node115-l1map-vote-order/entry.rs
types=$p/RE-001-node115-alt-vote-ordering/base-types/src/lib.rs
mkdir -p work
out=$(mktemp -d "$PWD/work/vote-frames.XXXXXXXX")
echo "$out"
export CARGO_INCREMENTAL=0
target=x86_64-unknown-linux-gnu
cargo_flags=(+1.95.0 rustc --release --offline --locked -j3)
flags=(-Csave-temps -Csymbol-mangling-version=v0 -Clinker=true)
cargo "${cargo_flags[@]}" --manifest-path "$vote/harness/Cargo.toml" --target "$target" \
    --target-dir "$out/maps" -p vote_maps_program -- "${flags[@]}"
for build in units names units-control; do
    units=16
    features=()
    case $build in
        units) units=8 ;;
        names) features=(--features names-unit) ;;
    esac
    cargo "${cargo_flags[@]}" --manifest-path "$eq/harness/Cargo.toml" --target-dir "$out/$build" \
        "${features[@]}" -- "${flags[@]}" -Ccodegen-units="$units"
done

rust=(+1.95.0 --edition=2024 --target="$target" -Copt-level=3 -Coverflow-checks=yes)
rustc "${rust[@]}" --crate-name=base_types --crate-type=rlib "$types" -o "$out/libbase_types.rlib"
for variant in entry:12 control:16 single:8; do
    dir="$out/${variant%:*}"
    mkdir "$dir"
    user=()
    if [[ $variant == single:* ]]; then user=(--cfg single_user); fi
    rustc "${rust[@]}" --extern base_types="$out/libbase_types.rlib" --crate-name=entry "$entry" \
        "${user[@]}" --crate-type=cdylib -Clto=thin -Csave-temps -Ccodegen-units="${variant#*:}" \
        -Clink-arg=-Wl,--unresolved-symbols=ignore-all -o "$dir/libentry.so"
done
python3 -B "$packet/replay.py" --objects "$out"
