#!/usr/bin/env bash
set -euo pipefail
d=$(dirname "$0")
out=${1:?fresh directory under work}
mkdir "$out"
target=x86_64-unknown-linux-gnu
manifest=research/work-items/RE-010-i3912-action-serializers-rmp0814/harness/Cargo.toml
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$PWD/$out/deps}" CARGO_BUILD_JOBS=2
rustc +1.95.0 --version
cargo +1.95.0 --version
sha256sum "${manifest%/*}/Cargo.lock" "$d/driver.rs" "$d/../RE-005-i3912-pretty-liquidate/profile.py"
RUSTFLAGS="-C save-temps --remap-path-prefix=$PWD=." cargo +1.95.0 build --manifest-path "$manifest" \
    -p serde -p rmp-serde -p rmp -p tikv-jemallocator -p node115-alt-trading-action-serialize \
    --offline --locked --release --target "$target" >"$out/deps.log" 2>&1 || { tail -30 "$out/deps.log"; exit 1; }
deps="$CARGO_TARGET_DIR/$target/release/deps"
libraries() {
    args=()
    for name in "$@"; do
        libs=("$deps"/lib"$name"-*.rlib)
        test "${#libs[@]}" = 1 && test -f "${libs[0]}" || exit 1
        args+=(--extern "$name=${libs[0]}")
    done
}
base="$d/../RE-005-i3912-pretty-liquidate"
for mode in ordinary digits; do
    dir="$out/$mode"
    mkdir "$dir"
    cp -r src/node-runtime/vendor/serde_json-1.0.154/src "$dir/src"
    python3 "$base/profile.py" "$dir/src" ordinary
    python3 - "$dir/src/ser.rs" "$mode" <<'PY'
from pathlib import Path
import sys

path = Path(sys.argv[1])
s = path.read_text()
a = s.index("    fn write_u32<W>")
b = s.index("        let mut buffer", a)
c = s.index("\n    }", b)
assert "write_part(writer,s.as_bytes())" in s[b:c]
if sys.argv[2] == "ordinary":
    body = '        writer.write_fmt(format_args!("{}", value))'
else:
    body = s[b:c].replace("write_part(writer,s.as_bytes())", "writer.write_all(s.as_bytes())")
path.write_text(s[:b] + body + s[c:])
PY
    sha256sum "$dir"/src/{ser,error}.rs
    libraries serde_core itoa memchr zmij
    flags=(--remap-path-prefix="$PWD=." --remap-path-prefix="$out=liquidate" --edition=2021 -Copt-level=3 -Coverflow-checks=yes --target "$target" -L "dependency=$deps")
    rustc +1.95.0 "${flags[@]}" --crate-name serde_json --crate-type lib -Cembed-bitcode=yes \
        "${args[@]}" --cfg 'feature="raw_value"' --cfg 'feature="std"' --cfg 'feature="unbounded_depth"' \
        --cfg 'fast_arithmetic="64"' --out-dir "$dir" "$dir/src/lib.rs"
    libraries node115_alt_trading_action_serialize serde rmp_serde rmp tikv_jemallocator
    build() {
        rustc +1.95.0 "${flags[@]}" -Clto=thin -Csave-temps --crate-name tagged_arm_rmp \
            --extern "serde_json=$dir/libserde_json.rlib" "${args[@]}" -L "dependency=$CARGO_TARGET_DIR/release/deps" \
            --out-dir "$1" "$d/driver.rs" -Ccodegen-units=1 -Cllvm-args=-threads=3 "${@:2}"
        echo "$1"
        nm -S --radix=d -C "$1/tagged_arm_rmp" | grep 'LiquidateAction.*serialize'
    }
    build "$dir"
    if [[ $mode == digits ]]; then
        mkdir "$out/unaligned"
        build "$out/unaligned" -Cllvm-args=-align-loops=1
    fi
done
