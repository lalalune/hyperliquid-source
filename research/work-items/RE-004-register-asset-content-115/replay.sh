#!/usr/bin/env bash
set -euo pipefail
p=$(dirname "$0")
h=research/work-items/RE-004-i3908-p02c-content-serializers/harness
mkdir -p work
out=$(mktemp -d work/asset-content.XXXXXXXX)
rustc +1.95.0 -vV
python3 -c 'import capstone,elftools,sys;print(sys.version.split()[0],capstone.__version__,elftools.__version__)'
sha256sum "$p"/{deploy,probe}.rs "$h"/{Cargo.lock,l1/src/{lib,deploy,unvalidated}.rs}
deps=$PWD/work/asset-content-deps
CARGO_TARGET_DIR="$deps" RUSTFLAGS="-C save-temps" cargo +1.95.0 build -j 4 --release --target x86_64-unknown-linux-gnu --offline --locked --manifest-path "$h/Cargo.toml" >"$out/build.log" 2>&1 || { tail -40 "$out/build.log"; exit 1; }
d=$deps/x86_64-unknown-linux-gnu/release/deps
args=(--crate-name probe --edition 2021 -Copt-level=3 -Coverflow-checks=yes -Ccodegen-units=16 -Clto=thin -L dependency="$d" -L dependency="$deps/release/deps")
for lib in serde serde_json rmp_serde tikv_jemallocator hl_i3908_p02c_l1; do
    f=("$d"/lib"$lib"-*.rlib)
    test "${#f[@]}" = 1
    args+=(--extern "$lib=${f[0]}")
done
for b in first second; do
    mkdir "$out/$b"
    rustc +1.95.0 "${args[@]}" -Csave-temps --emit=obj --out-dir "$out/$b" "$p/probe.rs"
    python3 -B "$p/check_content.py" "$out/$b" "$@"
    set --
done
rustc +1.95.0 "${args[@]}" --test "$p/probe.rs" -o "$out/tests"
"$out/tests" --test-threads=1
