#![forbid(unsafe_code)]
use std::hint::black_box as bb;
use alloy_primitives::{U256, U128, U64, U160, U8, U32, I256, B256, B128, B64, B512, FixedBytes, Address, Bloom, Bytes};
use std::collections::{HashMap, BTreeMap};
#[derive(serde::Serialize, serde::Deserialize, PartialEq, Debug)]
#[serde(untagged)]
enum Un<T> { A(T), B(String) }
#[derive(serde::Serialize, serde::Deserialize, PartialEq, Debug)]
struct Fl<T> { #[serde(flatten)] m: BTreeMap<String, T> }
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
macro_rules! probe {
    ($t:ty, $v:expr) => {{
        let v: $t = bb($v);
        let a = serde_json::to_vec(&v).unwrap();
        let b = serde_json::to_vec_pretty(&v).unwrap();
        let s = serde_json::to_string(&v).unwrap();
        let mut w = Vec::new(); serde_json::to_writer(&mut w, &v).unwrap();
        let r = rmp_serde::to_vec(&v).unwrap();
        let rn = rmp_serde::to_vec_named(&v).unwrap();
        let x: $t = serde_json::from_slice(bb(&a)).unwrap();
        let y: $t = serde_json::from_str(bb(&s)).unwrap();
        let z: $t = serde_json::from_reader(bb(&b[..])).unwrap();
        let q: $t = rmp_serde::from_slice(bb(&r)).unwrap();
        let q2: $t = rmp_serde::from_read(bb(&rn[..])).unwrap();
        let jv: serde_json::Value = serde_json::to_value(&v).unwrap();
        let p: $t = serde_json::from_value(bb(jv)).unwrap();
        println!("{} {} {} {} {} {}", a.len() + b.len() + w.len() + r.len(), x == y, z == q, q2 == p, s.len(), rn.len());
    }};
}
fn main() {
    let n = bb(std::env::args().count()) as u64;
    probe!(U256, U256::from(n) << 100);
    probe!(U128, U128::from(n));
    probe!(U64, U64::from(n));
    probe!(U160, U160::from(n));
    probe!(B256, B256::repeat_byte(n as u8));
    probe!(Address, Address::repeat_byte(n as u8));
    probe!(U8, U8::from(n as u8));
    probe!(U32, U32::from(n as u32));
    probe!(I256, I256::try_from(n as i64).unwrap());
    probe!(B128, B128::repeat_byte(n as u8));
    probe!(B64, B64::repeat_byte(n as u8));
    probe!(B512, B512::repeat_byte(n as u8));
    probe!(FixedBytes<4>, FixedBytes::<4>::repeat_byte(n as u8));
    probe!(FixedBytes<48>, FixedBytes::<48>::repeat_byte(n as u8));
    probe!(Bloom, Bloom::repeat_byte(n as u8));
    probe!(Bytes, Bytes::from(vec![n as u8; 3]));
    probe!(Un<U256>, Un::A(U256::from(n)));
    probe!(Un<Address>, Un::A(Address::repeat_byte(n as u8)));
    probe!(Un<B256>, Un::A(B256::repeat_byte(n as u8)));
    probe!(Fl<U256>, Fl { m: BTreeMap::from([("a".to_string(), U256::from(n))]) });
    probe!(HashMap<U256, u64>, HashMap::from([(U256::from(n), n)]));
    probe!(HashMap<Address, u64>, HashMap::from([(Address::repeat_byte(n as u8), n)]));
    probe!(BTreeMap<B256, u64>, BTreeMap::from([(B256::repeat_byte(n as u8), n)]));
    probe!(Option<U256>, Some(U256::from(n)));
    probe!(Vec<U256>, vec![U256::from(n)]);
    probe!(Vec<Address>, vec![Address::repeat_byte(n as u8)]);
    let mut a: Vec<u64> = bb(Vec::new()); a.reserve(bb(n as usize)); a.push(n);
    let mut c: Vec<[u8; 24]> = bb(Vec::new()); c.reserve(bb(n as usize + 1)); c.push([n as u8; 24]);
    println!("{} {}", bb(a).len(), bb(c).len());
}
