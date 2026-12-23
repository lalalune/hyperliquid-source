#!/usr/bin/env bash
set -eu
base=$1
out=$2
mkdir "$out"
cp -R src/node-runtime/vendor/rmp-serde-1.3.0/{README.md,src} "$out/"
sed -i 's/^struct FallibleWriter/pub struct FallibleWriter/' "$out/src/encode.rs"
d=$base/x86_64-unknown-linux-gnu/release/deps
flags=(--edition=2021 --target x86_64-unknown-linux-gnu -Copt-level=3 -Coverflow-checks=yes -Ldependency="$base/release/deps" -Ldependency="$d" --out-dir "$out")
for lib in serde byteorder rmp tikv_jemallocator node115_alt_trading_action_serialize; do
 f=("$d"/lib"$lib"-*.rlib)
 flags+=(--extern "$lib=${f[0]}")
done
rustc +1.95.0 "${flags[@]}" --crate-name rmp_serde --crate-type rlib -Cembed-bitcode=yes "$out/src/lib.rs"
for mode in control outlined; do
    mkdir "$out/$mode"
    cp "$(dirname "$0")/trigger.rs" "$out/$mode/main.rs"
    if [ "$mode" = control ]; then
        sed -i 's/inline(never)/inline(always)/' "$out/$mode/main.rs"
    fi
    rustc +1.95.0 "${flags[@]}" --extern rmp_serde="$out/librmp_serde.rlib" --crate-name triggers \
        -Clto=thin -Ccodegen-units=8 -Csave-temps -Cllvm-args=-threads=2 \
        "$out/$mode/main.rs"
    cp "$out"/triggers.*.rcgu.o "$out/$mode/"
done
# Preserve separate error propagation for the two unit variants.
for mode in propagated explicit; do
    mkdir "$out/$mode"
    sed -E 's/inline\(never\)/inline(always)/;s/=> (s.serialize_unit_variant.*),/=> Ok(\1?),/' \
        "$(dirname "$0")/trigger.rs" >"$out/$mode/main.rs"
    if [ "$mode" = explicit ]; then
        sed -i '424s/if self.se.config.is_named {/if u8::from(self.se.config.is_named) == 1 {/' "$out/src/encode.rs"
        grep -q 'if u8::from(self.se.config.is_named) == 1 {' "$out/src/encode.rs"
        rustc +1.95.0 "${flags[@]}" --crate-name rmp_serde --crate-type rlib -Cembed-bitcode=yes "$out/src/lib.rs"
    fi
    rustc +1.95.0 "${flags[@]}" --extern rmp_serde="$out/librmp_serde.rlib" --crate-name triggers \
        -Clto=thin -Ccodegen-units=8 -Csave-temps -Cllvm-args=-threads=2 \
        "$out/$mode/main.rs"
    cp "$out"/triggers.*.rcgu.o "$out/$mode/"
done
