#!/usr/bin/env bash
set -euo pipefail
out=${1:?fresh work/subdir}
[[ "$out" =~ ^work/[a-zA-Z0-9_-]+$ ]]
mkdir "$out"
cp -R research/work-items/RE-010-alt-action-serializers/harness "$out/"
cp -R src/node-runtime/vendor/serde-1.0.229 "$out/serde"
cp -R src/node115-alt-trading-action-serialize "$out/action"
sed 's|a/research/work-items/RE-010-alt-action-serializers/|a/|g;s|b/research/work-items/RE-010-alt-action-serializers/|b/|g;s|src/node115-alt-trading-action-serialize/|action/|g' research/work-items/RE-010-i3912-validator-l1-vote-serializers/l1-vote-text.patch |patch -p1 --fuzz=0 -s -d "$out"
sed -i 's|path = "../|path = "../../../src/|g' "$out/action/Cargo.toml"
sed -i -e 's|../../../../src/|../../../src/|g' -e 's|../../RE-012-|../../../research/work-items/RE-012-|' \
    -e 's|../../../src/node-runtime/vendor/serde-1.0.229|../serde|' \
    -e 's|../../../src/node115-alt-trading-action-serialize|../action|' "$out/harness/Cargo.toml"
cp -R src/node115-db/vendor/rmp-0.8.14 "$out/rmp"
cp -R src/node-runtime/vendor/rmp-serde-1.3.0 "$out/rmps"
cp research/work-items/RE-010-i3912-action-serializers-rmp0814/harness/Cargo.lock "$out/harness/"
sed -i '/^pub fn write_map_len</i#[inline]' "$out/rmp/src/encode/mod.rs"
sed -i '18s/{encode, Marker}/encode/
182s/inline/inline(always)/
184s/Result<Marker/Result<()/
735s/inline/inline(always)/
701s/len))/len).map(drop))/
737s/len))/len).map(drop))/' "$out/rmps/src/encode.rs"
sed -i '/^\[patch.crates-io\]/a paste = { path = "../../../src/node115-l1-block-number-precompile/vendor/paste-1.0.15" }
s|../../../src/node-runtime/vendor/rmp-0.8.15|../rmp|
s|../../../src/node-runtime/vendor/rmp-serde-1.3.0|../rmps|' "$out/harness/Cargo.toml"
s=$out/action/src/vote_global.rs
sed -i '/^pub enum ValidatorL1VoteAction {/,/^}/s/token: Unvalidated<Token>/token: VoteToken<Token>/' "$s"
cat >>"$s" <<'RS'
pub struct VoteToken<T>(pub T);
impl<T: Serialize> Serialize for VoteToken<T> {
    #[inline(never)]
    fn serialize<S: serde::Serializer>(&self, s:S)->Result<S::Ok,S::Error> {
        s.serialize_newtype_struct("Unvalidated",&self.0)
    }
}
RS
s=$out/harness/src/separate.rs
sed -i '/pub enum Tagged {/a\    Other(Retain),
s/Direct<Unvalidated<Token>>/Direct<node115_alt_trading_action_serialize::vote_global::VoteToken<Token>>/' "$s"
cat >>"$s" <<'RS'

pub struct Retain;
impl Serialize for Retain {
    #[inline(never)]
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        std::hint::black_box(S::serialize_tuple_variant as fn(_, _, _, _, _) -> _);
        std::hint::black_box(S::serialize_struct_variant as fn(_, _, _, _, _) -> _);
        std::hint::black_box(S::serialize_newtype_variant::<node115_alt_trading_action_serialize::outcome::OutcomeDeployOperation> as fn(_,_,_,_,&_)->_);
        s.serialize_unit_struct("Retain")
    }
}
RS
sed -i '/^pub fn held(held: .*Written {/a\    let mut owned = rmp_serde::Serializer::new(Vec::new()).with_struct_map();\n    std::hint::black_box(held.serialize(\&mut owned)).ok();\n    std::hint::black_box(owned.into_inner());' "$s"
export CARGO_TARGET_DIR="$PWD/$out" RUSTFLAGS='-C save-temps' CARGO_PROFILE_RELEASE_CODEGEN_UNITS=4 CARGO_BUILD_JOBS=5
cargo +1.95.0 build --release --offline --locked --target x86_64-unknown-linux-gnu --manifest-path "$out/harness/Cargo.toml" --features separate-unit,l1-vote-text --bin shared
