#!/bin/bash
set -euo pipefail
if [ "$#" -ne 1 ]; then
    echo "usage: $0 <arg1>" >&2
    exit 2
fi
# Reuse the exact locked state dependencies and ThinLTO driver.
root=research/work-items
out=$1
mkdir "$out"
python3 -B "$root/RE-001-foundation-map-json/stage.py" "$out/rows"
export CARGO_INCREMENTAL=0 CARGO_BUILD_JOBS=5
export RUSTFLAGS='-Csave-temps -Csymbol-mangling-version=v0'
cargo +1.95.0 build --release --offline --locked --target x86_64-unknown-linux-gnu \
    --manifest-path "$out/rows/Cargo.toml" --target-dir "$out/deps"
for case in liq pro; do
    dest="$out/$case"
    mkdir -p "$dest/src"
    cp "$root/RE-001-foundation-precompile-outer/build.sh" "$dest"
    cp "$root/RE-001-foundation-precompile-outer/src/main.rs" "$dest/src/"
    if [[ $case == liq ]]; then
        cp "$root/RE-001-node115-liquidate-map-27cba90/src/lib.rs" "$dest/src"
        control=6
    else
        # Exercise StrRead as well as the existing MessagePack path.
        sed 's/drop(black_box(serde_json::from_slice::<Proposals>(data)));/if let Ok(s) = std::str::from_utf8(data) { drop(black_box(serde_json::from_str::<Proposals>(s))); }/' \
            "$root/RE-001-node115-proposal-map-27fdf10/src/lib.rs" > "$dest/src/lib.rs"
        control=4
    fi
    for run in o8 b8 o$control; do
        taskset -c 0-4 bash "$dest/build.sh" "$dest/$run" "$out/deps" "${run:1}"
    done
done
