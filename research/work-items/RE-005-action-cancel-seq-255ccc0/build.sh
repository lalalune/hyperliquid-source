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
sha256sum "$d/empty.py" "${manifest%/*}/Cargo.lock" "$d/driver.rs" "research/work-items/RE-005-action-pretty-25e33a0/fields.rs" "research/work-items/RE-005-i3912-pretty-signature/profile.py"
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
for variant in oid cloid; do
    extra=()
    if [[ $variant == cloid ]]; then extra=(--cfg cloid); fi
    mkdir "$out/$variant"
    for n in ordinary split; do
        dir=$out/$variant/$n
        mkdir "$dir"
        cp -r src/node-runtime/vendor/serde_json-1.0.154/src "$dir/src"
        python3 research/work-items/RE-005-i3912-pretty-signature/profile.py "$dir/src" forced
        sed -i 's/\.write_i64(\&mut self.writer, value)/.write_i64(\&mut *self.writer, value)/; /fn write_i64<W>/,/fn write_i128<W>/s/buffer.format(value)/digits::<W, _>(value, \&mut buffer)/' "$dir/src/ser.rs"
        sed -i "s/Compound::RawValue { .. } => unreachable!()/Compound::RawValue { .. } => invalid_map()/g" "$dir/src/ser.rs"
        cat "research/work-items/RE-005-action-pretty-25e33a0/fields.rs" >> "$dir/src/ser.rs"
        if [[ $n == ordinary ]]; then python3 "$d/empty.py" "$dir/src/ser.rs"; fi
        sed -i -E "s/(begin_array|end_array|begin_array_value)\(\&mut (ser|self).writer/\1(\&mut *\2.writer/g" "$dir/src/ser.rs"
        sha256sum "$dir"/src/{ser,error}.rs
        libraries serde_core itoa memchr zmij
        flags=(--remap-path-prefix="$PWD=." --remap-path-prefix="$out=pretty-actions" --edition=2021 -Copt-level=3 -Coverflow-checks=yes --target "$target" -L "dependency=$deps")
        rustc +1.95.0 "${flags[@]}" --crate-name serde_json --crate-type lib -Cembed-bitcode=yes \
            "${args[@]}" --cfg 'feature="raw_value"' --cfg 'feature="std"' --cfg 'feature="unbounded_depth"' \
            --cfg 'fast_arithmetic="64"' --out-dir "$dir" "$dir/src/lib.rs"
        libraries node115_alt_trading_action_serialize serde rmp_serde rmp tikv_jemallocator
        build() {
            rustc +1.95.0 "${flags[@]}" -Clto=thin -Csave-temps --crate-name tagged_arm_rmp \
                --extern "serde_json=$dir/libserde_json.rlib" "${args[@]}" -L "dependency=$CARGO_TARGET_DIR/release/deps" \
                --out-dir "$1" "$d/driver.rs" -Ccodegen-units=2 -Cllvm-args=-threads=2 "${@:2}"
            echo "$1"
            nm -S --radix=d -C "$1/tagged_arm_rmp" | grep -E 'collect_seq|records'
        }
        build "$dir" "${extra[@]}"
    done
done
