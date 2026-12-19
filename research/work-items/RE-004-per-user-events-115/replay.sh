#!/usr/bin/env bash
set -euo pipefail
p=$(dirname "$0")
h=research/work-items/RE-004-i3908-p02c-content-serializers/harness
mkdir -p work
out=$(mktemp -d work/per-user-events.XXXXXXXX)
rustc +1.95.0 -vV
python3 -c 'import capstone,elftools,sys;print(sys.version.split()[0],capstone.__version__,elftools.__version__)'
sha256sum "$p"/{emit,controls}.rs "$h"/{Cargo.lock,Cargo.toml}
deps=$PWD/work/asset-content-deps
CARGO_TARGET_DIR="$deps" RUSTFLAGS="-C save-temps" cargo +1.95.0 build -j 4 --release --target x86_64-unknown-linux-gnu --offline --locked --manifest-path "$h/Cargo.toml" >"$out/build.log" 2>&1 || { tail -40 "$out/build.log"; exit 1; }
d=$deps/x86_64-unknown-linux-gnu/release/deps
args=(--crate-name probe --edition 2024 -Copt-level=3 -Coverflow-checks=yes -Ccodegen-units=16 -Clto=thin -L dependency="$d" -L dependency="$deps/release/deps")
for lib in tikv_jemallocator; do
    f=("$d"/lib"$lib"-*.rlib)
    test "${#f[@]}" = 1
    args+=(--extern "$lib=${f[0]}")
done
for b in first second; do
    mkdir "$out/$b"
    rustc +1.95.0 "${args[@]}" --crate-type=cdylib -Csave-temps --emit=obj --out-dir "$out/$b" "$p/emit.rs"
    python3 -B "$p/check_events.py" "$out/$b" "$@"
    set --
done
rustc +1.95.0 "${args[@]}" --test "$p/emit.rs" -o "$out/tests"
"$out/tests" --test-threads=1
