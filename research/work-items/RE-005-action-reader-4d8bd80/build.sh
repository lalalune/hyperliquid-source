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
export CARGO_BUILD_JOBS=5 RUSTFLAGS='-C save-temps' CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16
for run in build repeat; do
    export CARGO_TARGET_DIR="$PWD/$out/$run"
    cargo +1.95.0 build --release --offline --locked --target x86_64-unknown-linux-gnu \
        --manifest-path "$T/$D/Cargo.toml"
done
