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
cp -r src/node-runtime/vendor/rmp-serde-1.3.0 "$T/rmp-serde"
sed -i 's|../../../../src/node-runtime/vendor/rmp-serde-1.3.0|../../../../rmp-serde|' "$T/$D/Cargo.toml"
export CARGO_BUILD_JOBS=5 RUSTFLAGS='-C save-temps' CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16
for run in direct directrepeat stock repeat collection; do
    f="$T/$S/src/outcome.rs"
    cp "$S/src/outcome.rs" "$f"
    case "$run" in
        direct|directrepeat) inner=String ;;
        repeat) inner=UnvalidatedString ;;
        collection) inner='crate::unvalidated::UnvalidatedCollection<String>' ;;
    esac
    if [ "$run" != stock ]; then
        sed -i '78s/UnvalidatedString/TemplateId/' "$f"
        printf '\n#[derive(Deserialize)]\npub struct TemplateId(pub %s);\n' "$inner" >>"$f"
    fi
    export CARGO_TARGET_DIR="$PWD/$out/$run"
    cargo +1.95.0 build --release --offline --locked --target x86_64-unknown-linux-gnu \
        --manifest-path "$T/$D/Cargo.toml"
done
