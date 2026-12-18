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
sha256sum "${manifest%/*}/Cargo.lock" "$d/driver.rs"
RUSTFLAGS="-C save-temps" cargo +1.95.0 build --manifest-path "$manifest" \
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
base=$CARGO_TARGET_DIR
dep=$deps
o=$out/serde
mkdir "$o"
cp -r src/node-runtime/vendor/serde-1.0.229/src "$o/"
sed -i '409i\        #[inline(always)]
418i\        #[inline(never)]
196i\    #[inline(never)]
311i\    #[inline(never)]' "$o/src/private/ser.rs"
sed -i "s/^struct TaggedSerializer/pub struct TaggedSerializer/;s/^mod content {/pub mod content {/" "$o/src/private/ser.rs"
cat >> "$o/src/private/ser.rs" <<'RS'
#[inline(never)]
pub fn append_field(fields: &mut Vec<(&'static str, Content)>, key: &'static str, value: Content) {
    fields.push((key,value))
}
RS
python3 - "$o/src/private/ser.rs" <<'PYTHON'
from pathlib import Path
import sys
p = Path(sys.argv[1])
s = p.read_text()
i = s.index('            let value = tri!(value.serialize(ContentSerializer::<M::Error>::new()));',
            s.index('impl<M> ser::SerializeStructVariant for SerializeStructVariantAsMapValue<M>'))
j = s.index('\n        }', i)
s = s[:i] + """            let add = |fields: &mut Vec<(&'static str, Content)>, value: &T| {
                let value = tri!(value.serialize(ContentSerializer::<M::Error>::new()));
                fields.push((key, value));
                Ok(())
            };
            add(&mut self.fields, value)""" + s[j:]
p.write_text(s)
PYTHON
export OUT_DIR=$(echo "$base"/x86_64-unknown-linux-gnu/release/build/serde-*/out)
rustc +1.95.0 --crate-name serde --edition=2021 -Cmetadata=lane26 -Copt-level=3 -Cembed-bitcode=yes -Coverflow-checks=yes --target x86_64-unknown-linux-gnu --crate-type lib --out-dir "$o" "$o/src/lib.rs" --cfg 'feature="derive"' --cfg 'feature="serde_derive"' --cfg 'feature="std"' --extern serde_core=$(echo "$dep"/libserde_core-*.rlib) --extern serde_derive=$(echo "$base"/release/deps/libserde_derive-*.so) -L "dependency=$dep" -L "dependency=$base/release/deps"
libraries node115_alt_trading_action_serialize rmp_serde rmp tikv_jemallocator
for i in owned named control; do
    threshold=275
    if [ "$i" = control ]; then threshold=180; fi
    mkdir "$out/$i"
    rustc +1.95.0 --edition=2021 -Copt-level=3 -Coverflow-checks=yes --target "$target" \
        -L "dependency=$deps" -L "dependency=$CARGO_TARGET_DIR/release/deps" \
        -Clto=thin -Csave-temps --crate-name tagged_arm_rmp "${args[@]}" \
        --extern "serde=$o/libserde.rlib" --out-dir "$out/$i" "$d/driver.rs" -Ccodegen-units=1 --cfg "$i" -Cllvm-args=-inline-threshold="$threshold"
    echo "$i CGUs 1 threshold $threshold"
    nm -SC --radix=d "$out/$i/tagged_arm_rmp" | grep -E 'CSignerAction|TaggedSerializer.*serialize_struct_variant'
done
