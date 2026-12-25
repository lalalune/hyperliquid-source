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
for suffix in _joint "" _push; do
o=$out/serde$suffix
mkdir "$o"
cp -r src/node-runtime/vendor/serde-1.0.229/src "$o/"
sed -i '368i\        #[inline(never)]
409i\        #[inline(never)]
782i        #[inline(always)]
418i\        #[inline(never)]
196i\    #[inline(never)]
311i\    #[inline(never)]' "$o/src/private/ser.rs"
cat >> "$o/src/private/ser.rs" <<'RS'
#[inline(never)]
pub fn append_content(fields: &mut Vec<Content>, value: Content) { fields.push(value) }
#[inline(never)]
pub fn append_field(fields: &mut Vec<(&'static str, Content)>, key: &'static str, value: Content) {
    fields.push((key,value))
}
RS
if [[ -z "$suffix" ]]; then
    sed -i '963s/self.fields.push((key, value));/self.fields.extend([(key, value)]);/;958i        #[inline(always)]' "$o/src/private/ser.rs"
elif [[ "$suffix" == _joint ]]; then
    cat > "$o/extend.rs" <<'RS'
    impl<E: ser::Error> SerializeStruct<E> {
        #[inline(always)]
        pub fn extend_field<T: ?Sized + Serialize>(&mut self, key: &'static str, value: &T) -> Result<(), E> {
            let value = tri!(value.serialize(ContentSerializer::<E>::new()));
            self.fields.extend([(key, value)]);
            Ok(())
        }
    }
RS
    sed -i -e '341s/mod content/pub mod content/' -e "949r $o/extend.rs" "$o/src/private/ser.rs"
fi
sha256sum "$o/src/private/ser.rs"
export OUT_DIR=$(echo "$base"/x86_64-unknown-linux-gnu/release/build/serde-*/out)
rustc +1.95.0 --crate-name serde --edition=2021 -Cmetadata=lane26 -Copt-level=3 -Cembed-bitcode=yes -Coverflow-checks=yes --target x86_64-unknown-linux-gnu --crate-type lib --out-dir "$o" "$o/src/lib.rs" --cfg 'feature="derive"' --cfg 'feature="serde_derive"' --cfg 'feature="std"' --extern serde_core=$(echo "$dep"/libserde_core-*.rlib) --extern serde_derive=$(echo "$base"/release/deps/libserde_derive-*.so) -L "dependency=$dep" -L "dependency=$base/release/deps"
libraries node115_alt_trading_action_serialize rmp_serde rmp tikv_jemallocator serde_json
for mode in json rmp; do
    profile=$mode$suffix
    flags=()
    if [[ "$mode" == rmp ]]; then flags+=(--cfg rmp); fi
    if [[ "$suffix" == _joint ]]; then
        flags+=(--cfg joint)
        if [[ "$mode" == rmp ]]; then flags+=(-Zmutable-noalias=no -Cno-vectorize-slp); fi
    fi
    src="$d/driver.rs"
    mkdir "$out/$profile"
    RUSTC_BOOTSTRAP=tagged_arm_rmp rustc +1.95.0 --edition=2021 -Copt-level=3 \
        -Coverflow-checks=yes --target "$target" -L "dependency=$deps" \
        -L "dependency=$CARGO_TARGET_DIR/release/deps" -Clto=thin -Csave-temps \
        --crate-name tagged_arm_rmp "${args[@]}" --extern "serde=$o/libserde.rlib" \
        --out-dir "$out/$profile" "$src" -Ccodegen-units=1 -Csymbol-mangling-version=v0 "${flags[@]}"
    echo "$profile"
    nm -SC --radix=d "$out/$profile/tagged_arm_rmp" | grep -E 'serialize_newtype_struct|RawMarginTable'
done
done
