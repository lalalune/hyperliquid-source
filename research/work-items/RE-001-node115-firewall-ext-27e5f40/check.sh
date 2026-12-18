#!/bin/bash
set -eu
p=research/work-items/RE-001-node115-firewall-ext-27e5f40
export RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0"
rustc +1.95.0 -V
cargo +1.95.0 -V
python3 -c 'import elftools,platform; print(platform.python_version(), "pyelftools", elftools.__version__)'
base=${1:-$(mktemp -d "$PWD/work/firewall.XXXXXX")}
for n in 1 2; do
    export CARGO_TARGET_DIR="$base/$n"
    echo "Build $n"
    alt=${2:-$base/three}/$n
    if [ "$#" = 0 ]; then
        mkdir -p "$base/three"
        (cd "$p"; cargo +1.95.0 build --target-dir "$alt" --release --locked --offline --target x86_64-unknown-linux-gnu -j 2 --config profile.release.package.map_rows.codegen-units=3) >"$alt.log" 2>&1 || { tail -30 "$alt.log"; exit 1; }
        (cd "$p"; cargo +1.95.0 build --release --locked --offline --target x86_64-unknown-linux-gnu -j 1) >"$CARGO_TARGET_DIR.log" 2>&1 || { tail -30 "$CARGO_TARGET_DIR.log"; exit 1; }
    fi
    deps="$CARGO_TARGET_DIR/x86_64-unknown-linux-gnu/release/deps"
    python3 "$p/firewall.py" "$deps" "$alt/x86_64-unknown-linux-gnu/release/deps"
    python3 research/work-items/RE-008-alt-state-decoders/census.py --packet "$p" --verify --rebuild "$deps"
done
