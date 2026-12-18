#!/bin/bash
set -eu
p=research/work-items/RE-001-node115-annotation-builder-2dae0d0
base=research/work-items/RE-001-node115-perp-annotation-27fe5b0
export RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0"
rustc +1.95.0 -vV
cargo +1.95.0 -V
python3 -c 'import elftools,platform; print(platform.python_version(), "pyelftools", elftools.__version__)'
sha256sum "$base"/{Cargo.lock,Cargo.toml,src/lib.rs,src/main.rs}
root=${1:-$(mktemp -d "$PWD/work/annotation-builder.XXXXXX")}
for n in 1 2; do
    export CARGO_TARGET_DIR="$(realpath "$root")/$n"
    if [ "$#" = 0 ]; then
        for mode in main control; do
            flags=()
            if [ "$mode" = control ]; then
                flags=(--features map-only --config profile.release.package.map_rows.codegen-units=8)
            fi
            dir="$CARGO_TARGET_DIR-$mode"
            mkdir "$dir"
            touch "$dir/stamp"
            cargo +1.95.0 build --manifest-path "$base/Cargo.toml" --release --locked --offline \
                --target x86_64-unknown-linux-gnu -j 5 "${flags[@]}" >&2
            find "$CARGO_TARGET_DIR/x86_64-unknown-linux-gnu/release/deps" \
                -name 'map_rows_bin-*.map_rows-*.rcgu.o.rcgu.o' -newer "$dir/stamp" -exec cp -t "$dir" {} +
        done
        bash "$p/link.sh" "$CARGO_TARGET_DIR" >&2
    fi
    python3 -B "$p/annotation.py" "$CARGO_TARGET_DIR" >"$root/$n.log"
done
cmp "$root/1.log" "$root/2.log"
cat "$root/1.log"
echo 'Two builds agree.'
python3 -B research/work-items/RE-008-alt-state-decoders/census.py --packet "$p" --verify
