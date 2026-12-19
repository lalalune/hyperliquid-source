#!/usr/bin/env bash
set -eu
out=$1
test ! -e "$out"
mkdir -p "$out"
T="$out/tree"
D=research/work-items/RE-010-alt-action-deserializers/harness
S=src/node115-alt-trading-action-deserialize
mkdir -p "$T/research/work-items"
cp -r --parents "$D" "$T"
cp -r --parents "$S" "$T"
for p in src/*;do if [ -d "$p" ] && [ "$p" != "$S" ]; then ln -s "$PWD/$p" "$T/src/"; fi; done
p=research/work-items/RE-012-node115-tuple-line-writers
ln -s "$PWD/$p" "$T/$p"
f="$T/$S/src/user.rs"
sed -i '/pub enum UserOutcomeAction {/i\    #[serde(remote = "Self")]' "$f"
cat >>"$f" <<'EOF'

impl<'de> serde::Deserialize<'de> for UserOutcomeAction {
    #[inline(never)]
    fn deserialize<D: serde::Deserializer<'de>>(input: D) -> Result<Self, D::Error> {
        Self::deserialize(input)
    }
}
EOF
# Give just the Action trait method an inline hint in the scratch derive.
cp -r src/node-runtime/vendor/serde_derive-1.0.229 "$T/derive"
sed -i 's|../../../../src/node-runtime/vendor/serde_derive-1.0.229|../../../../derive|' "$T/$D/Cargo.toml"
sed -i '/let impl_block = if let Some(remote)/i\    let hint = (ident == "Action").then(|| quote!(#[inline]));' "$T/derive/src/de.rs"
sed -i '/^                fn deserialize<__D>/i\                #hint' "$T/derive/src/de.rs"
export CARGO_BUILD_JOBS=5 RUSTFLAGS='-C save-temps' CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16
for run in build repeat control; do
    if [ "$run" = control ]; then
        sed -i 's/quote!(#\[inline\])/quote!(#[inline(always)])/' "$T/derive/src/de.rs"
    fi
    export CARGO_TARGET_DIR="$PWD/$out/$run"
    cargo +1.95.0 build --release --offline --locked --target x86_64-unknown-linux-gnu \
        --manifest-path "$T/$D/Cargo.toml"
done
