#!/bin/bash
set -eu
p=research/work-items/RE-001-node115-perp-annotation-27fe5b0
export RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0"
rustc +1.95.0 -V
cargo +1.95.0 -V
python3 -c 'import elftools,platform; print(platform.python_version(), "pyelftools", elftools.__version__)'
base=${1:-$(mktemp -d "$PWD/work/annotations.XXXXXX")}
for n in 1 2; do
    export CARGO_TARGET_DIR="$base/$n"
    for kind in main control; do
        options=()
        if [ "$kind" = control ]; then
            options=(--features map-only --config profile.release.package.map_rows.codegen-units=8)
        fi
        dir="$CARGO_TARGET_DIR-$kind"
        echo "Build $n $kind"
        if [ "$#" = 0 ]; then
            mkdir "$dir"
            touch "$dir/stamp"
            (cd "$p"; cargo +1.95.0 build --release --locked --offline --target x86_64-unknown-linux-gnu -j 5 "${options[@]}") >"$dir/build.log" 2>&1 || {
                tail -30 "$dir/build.log"
                exit 1
            }
            # Keep only this build's post-ThinLTO objects. Dependencies are
            # shared within a run, but never between the two clean runs.
            find "$CARGO_TARGET_DIR/x86_64-unknown-linux-gnu/release/deps" \
                -name 'map_rows_bin-*.map_rows-*.rcgu.o.rcgu.o' -newer "$dir/stamp" -exec cp -t "$dir" {} +
        fi
        if [ "$kind" = main ]; then
            python3 "$p/annotations.py" "$dir"
            python3 research/work-items/RE-008-alt-state-decoders/census.py --packet "$p" --verify --rebuild "$dir"
        else
            python3 "$p/annotations.py" "$dir" --control
        fi
    done
done
