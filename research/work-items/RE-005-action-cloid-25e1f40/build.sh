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
sha256sum "${manifest%/*}/Cargo.lock" "$d"/driver.rs "$d/../RE-005-action-compact-25e68b0"/{profile.py,fields.rs}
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
for mode in ordinary direct; do
    dir="$out/$mode"
    mkdir "$dir"
    cp -r src/node-runtime/vendor/serde_json-1.0.154/src "$dir/src"
    python3 "$d/../RE-005-action-compact-25e68b0/profile.py" "$dir/src/ser.rs"
    python3 - "$dir/src/ser.rs" <<'PROFILE'
from pathlib import Path
import sys

p = Path(sys.argv[1])
s = p.read_text()
# Keep the list traversal in the function that receives the vector.
s = s.replace("#[inline(never)]\n    fn collect_seq", "#[inline(always)]\n    fn collect_seq", 1)
assert "#[inline(always)]\n    fn collect_seq" in s
a = s.index("        if !matches!(self", s.index("pub fn field_with("))
b = s.index("        if let Compound::Map", a)
# A named-field callback accepts the normal map writer. A raw token
# requires serde_json's separate RawValueStrEmitter interface.
p.write_text(s[:a] + """        match self {
            Compound::Map { .. } => {},
            Compound::RawValue { .. } => {
                if key == crate::raw::TOKEN {
                    return Err(ser::Error::custom("raw values cannot use an object field callback"));
                }
                return Err(invalid_raw_value())
            },
        }
""" + s[b:])
PROFILE
    opt=()
    if [[ $mode == direct ]]; then opt+=(--cfg direct); fi
    sha256sum "$dir"/src/{ser,error}.rs
    libraries serde_core itoa memchr zmij
    flags=(--remap-path-prefix="$PWD=." --remap-path-prefix="$out=cloid" --edition=2021 -Copt-level=3 -Coverflow-checks=yes --target "$target" -L "dependency=$deps")
    rustc +1.95.0 "${flags[@]}" --crate-name serde_json --crate-type lib -Cembed-bitcode=yes \
        "${args[@]}" --cfg 'feature="raw_value"' --cfg 'feature="std"' --cfg 'feature="unbounded_depth"' \
        --cfg 'fast_arithmetic="64"' --out-dir "$dir" "$dir/src/lib.rs"
    libraries node115_alt_trading_action_serialize serde rmp_serde rmp tikv_jemallocator
    build() {
        rustc +1.95.0 "${flags[@]}" -Clto=thin -Csave-temps --crate-name tagged_arm_rmp \
            --extern "serde_json=$dir/libserde_json.rlib" "${args[@]}" -L "dependency=$CARGO_TARGET_DIR/release/deps" \
            --out-dir "$1" "$d/driver.rs" -Ccodegen-units=1 -Cllvm-args=-threads=3 "${@:2}"
        echo "$1"
        nm -S --radix=d -C "$1/tagged_arm_rmp" | grep 'CancelByCloidAction.*serialize'
    }
    build "$dir" "${opt[@]}"
done
