#!/usr/bin/env bash
# At repository root. Compile Rust only. Never link or run the capture.
set -euo pipefail
out=work/${1:?fresh output name}
mkdir "$out"
base=research/work-items/RE-001-node115-p06-l1map-readers/harness
cp -R "$base" "$out/harness"
v=$out/harness/l/src
source=research/work-items/RE-001-node115-alt-vote-ordering
sed 's/derive(/derive(serde::Deserialize, /g' "$source/base-types/src/lib.rs" >"$v/base_types.rs"
sed 's/derive(/derive(serde::Deserialize, /g;s/use base_types/use crate::base_types/' "$source/src/action.rs" >"$v/action.rs"
cp "$source/src/l1_map.rs" "$v/l1_map.rs"
cat >>"$v/l1_map.rs" <<'END'
impl<'de,K:Ord+serde::Deserialize<'de>,V:serde::Deserialize<'de>> serde::Deserialize<'de> for L1Map<K,V>{
    fn deserialize<D:serde::Deserializer<'de>>(de:D)->Result<Self,D::Error>{
        let v=Vec::<(K,V)>::deserialize(de)?;
        Ok(Self::Large(v.into_iter().collect()))
    }
}
END
cp "$(dirname "$0")/rows.rs" "$out/harness/l/src/lib.rs"
sed -i 's@"../../RE-@"../../../research/work-items/RE-@g; s@"../../../../src/@"../../../src/@g' "$out/harness/Cargo.toml"
printf '\n[profile.release.package.p06rows]\ncodegen-units = 16\n' >>"$out/harness/Cargo.toml"
export CARGO_BUILD_JOBS=4 RUSTFLAGS="-Csymbol-mangling-version=v0"
cargo +1.95.0 rustc --offline --locked --release --manifest-path "$out/harness/Cargo.toml" \
    --target-dir "$out/target" --target x86_64-unknown-linux-gnu -p p06rows_bin -- \
    -Clinker=true -Csave-temps -Cllvm-args=-import-instr-limit=60 -Cllvm-args=-inline-threshold=270 \
    -Cllvm-args=-inlinecold-threshold=45 -Cllvm-args=-inline-cold-callsite-threshold=45
mkdir "$out/objects"
cp "$out"/target/x86_64-unknown-linux-gnu/release/deps/*p06rows-*.rcgu.o.rcgu.o "$out/objects/"
