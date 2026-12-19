set -euo pipefail
d=research/work-items/RE-001-node115-foundation-smallmap-result-drops/harness
out=$1
mkdir "$out"
mkdir "$out/src"
cp "$d/Cargo.lock" "$out/"
sed -e "s|../../RE-002|../../research/work-items/RE-002|" -e "s|../../../../src/|../../src/|g" "$d/Cargo.toml" > "$out/Cargo.toml"
sed -n '/^use serde_json::Error/p; /^use std::{alloc/,/^fn keep() { black_box(drop_in_place/p' "$d/src/main.rs" > "$out/src/main.rs"
cat >>"$out/src/main.rs" <<'RS'

fn main() {
    keep();
    type K = [i64;4];
    use std::collections::{VecDeque,btree_map};
    type V = (Result<VecDeque<[u64;13]>,BTreeMap<[u64;4],[u64;9]>>, Result<VecDeque<[u64;12]>,BTreeMap<u64,[u32;21]>>);
    #[inline(never)] fn it_a<K,V>(it: btree_map::IntoIter<K,V>) {drop(it)}
    #[inline(never)] fn it_b<K,V>(it: btree_map::IntoIter<K,V>) {drop(it)}
    #[inline(never)] fn vd_a<T>(it: VecDeque<T>) {drop(it)}
    #[inline(never)] fn vd_b<T>(it: VecDeque<T>) {drop(it)}
    #[allow(dead_code)]
    enum L1Map<K,V> {Small(VecDeque<(K,V)>), Large(BTreeMap<K,V>)}
    fn sample<K,V>() {
        black_box([it_a::<K,V>,it_b::<K,V>]);
        black_box([vd_a::<(K,V)>,vd_b::<(K,V)>]);
        black_box(drop_in_place::<Result<L1Map<K,V>,Error>> as unsafe fn(_));
    }
    sample::<K,V>();
    sample::<[i64;3],[Vec<u64>;3]>();
    sample::<[i64;3],[String;3]>();
    sample::<K,[Vec<u64>;3]>();
}
RS
rustfmt +1.95.0 "$out/src/main.rs"
export RUSTFLAGS="-Csymbol-mangling-version=v0" CARGO_INCREMENTAL=0
cargo +1.95.0 rustc -j3 --manifest-path "$out/Cargo.toml" --offline --locked --release --quiet --features drop_by_reference -- -Csave-temps -Clinker=true
