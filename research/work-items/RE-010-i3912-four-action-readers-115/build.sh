#!/usr/bin/env bash
# RE-010 #3912. Rebuild the four remaining readers from existing offline probes.
set -euo pipefail
root=$(realpath "$(dirname "$0")/../../..")
out=$(realpath -m "${1:?new build directory under work/}")
cd "$root"
mkdir "$out"
rustc +1.95.0 -Vv
items=research/work-items
h=$items/RE-010-i3912-direct-action-decoders-wave2/harness
w="$out/stage"
mkdir -p "$w"
cp -R --parents "$h" "$w/"
ln -s "$root/src" "$w/src"
ln -s "$root/$items/RE-012-node115-tuple-line-writers" "$w/$items/"
sed -i 's|node-runtime/vendor/serde_json-1.0.154|global-constants/vendor/serde_json-1.0.152|;s/=1.0.154/=1.0.152/' "$w/$h"/{Cargo.toml,readers/Cargo.toml}
sed -i 's/"1.0.154"/"1.0.152"/' "$w/$h/Cargo.lock"
# Resolve the bytes dependency of the current model in the temporary tree.
cargo +1.95.0 metadata --offline --manifest-path "$w/$h/Cargo.toml" --format-version 1 >"$out/metadata.json"
triple=x86_64-unknown-linux-gnu
dest="$out/deps"
vendor=/home/ubuntu/hl/code_Mainnet/z_vendor
flags="-C save-temps --cap-lints allow"
for crate in serde serde_core serde_json; do
    path="node-runtime/vendor/$crate-1.0.229"
    if [[ $crate == serde_json ]]; then path=global-constants/vendor/serde_json-1.0.152; fi
    flags+=" --remap-path-prefix=$w/src/$path=$vendor/$crate"
done
CARGO_PROFILE_RELEASE_CODEGEN_UNITS=4 CARGO_TARGET_DIR="$dest" RUSTFLAGS="$flags" \
    cargo +1.95.0 rustc --release --offline --locked -j4 --target "$triple" \
        --manifest-path "$w/$h/Cargo.toml" --bin containers_all \
        --config 'target.x86_64-unknown-linux-gnu.jemalloc.rustc-link-lib=["c"]' \
        --config 'target.x86_64-unknown-linux-gnu.jemalloc.rustc-cfg=["prefixed"]' -- -Clinker=true
mkdir "$out/direct.objects"
ln "$dest/$triple"/release/deps/containers_all-*.o "$out/direct.objects/"

# Apply the vault comparison's field types to a scratch copy of the model.
model=src/node115-alt-trading-action-deserialize
t="$out/buffered"
mkdir -p "$t/src" "$t/$items"
cp -R "$model" "$t/src/"
ln -s "$root/$items/RE-010-alt-action-deserializers" "$t/$items/"
sed -i '/^pub struct VoteGlobalVaultModification/,/^}/{s/pub n: .*/pub n: Option<UnvalidatedString>,/;s/pub \([cl]\): .*/pub \1: Option<Unvalidated<u64>>,/}' "$t/$model/src/vote_global.rs"
sed 's/-Ccodegen-units=16/-Ccodegen-units=16 -Csymbol-mangling-version=v0 -Clinker=true/' \
    "$items/RE-005-i3912-buffered-dex-vote-match/build.sh" >"$t/b.sh"
(cd "$t" && bash b.sh "$t/o" "$dest" 260)
mkdir "$out/vault.objects"
ln "$t/o"/alt_action_harness.*.rcgu.o "$out/vault.objects/"
cargo +1.95.0 clean --locked --offline --target-dir "$dest" --manifest-path "$w/$h/Cargo.toml"
