set -euo pipefail
d=research/work-items/RE-001-node115-foundation-smallmap-result-drops/harness
out=$1
mkdir "$out"
mkdir "$out/src"
cp "$d/Cargo.lock" "$out/"
sed -e "s|../../RE-002|../../research/work-items/RE-002|" -e "s|../../../../src/|../../src/|g" "$d/Cargo.toml" > "$out/Cargo.toml"
sed '/^    model::/,$d' "$d/src/main.rs" > "$out/src/main.rs"
cat >>"$out/src/main.rs" <<'RS'
    model::<[u8;20], [u8;21]>();
    model::<[u8;21], [u8;20]>();
    model::<[u8;20], [u8;22]>();
    type K = [u64;4];
    type V = (SmallMap<K,[u64;9]>, SmallMap<K,[u64;8]>);
    model::<K,V>();
    black_box(drop_in_place::<std::collections::VecDeque<(K,V)>> as unsafe fn(_));
}
RS
export RUSTFLAGS="-Csymbol-mangling-version=v0" CARGO_INCREMENTAL=0
cargo +1.95.0 rustc -j3 --manifest-path "$out/Cargo.toml" --offline --locked --release --quiet --features drop_by_reference -- -Csave-temps -Clinker=true
