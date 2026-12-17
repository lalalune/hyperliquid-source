//! Clean-room harness for six serde_json 1.0.154 `SerializeStructVariant::serialize_field` instances of
//! node #115 (value serializer, preserve_order). Field types are layout stand-ins chosen from the #115
//! bodies: the variant names Proposer, NextProposer, Ip, Ok and Err come from #115 .rodata;
//! the type names are ours. Only built, never run.
use serde::ser::{SerializeStructVariant, Serializer};
use serde::Serialize;

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

macro_rules! hash { ($n:ident, $l:expr) => {
    pub struct $n(pub [u8; $l]);
    impl Serialize for $n {
        fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            let mut slice = [0u8; 2 + 2 * $l];
            impl_serde::serialize::serialize_raw(&mut slice, &self.0, s)
        }
    }
} }
hash!(H160, 20);
hash!(H256, 32);

/// Unit variants: serialized as Value::String, None as Value::Null.
#[derive(Serialize)]
pub enum Suspect { Proposer, NextProposer }

/// One newtype variant over a 1-aligned payload without a niche.
#[derive(Serialize)]
pub enum Endpoint { Ip(std::net::Ipv4Addr) }

/// 46 tags at offset 0 and at least 21 bytes, so Result<H160, Fault> uses tag 0x2e for Ok with H160 at +1.
#[derive(Serialize)]
pub enum Fault { V0([u8; 20]), V1, V2, V3, V4, V5, V6, V7, V8, V9, V10, V11, V12, V13, V14, V15, V16, V17, V18, V19, V20, V21, V22,
    V23, V24, V25, V26, V27, V28, V29, V30, V31, V32, V33, V34, V35, V36, V37, V38, V39, V40, V41, V42, V43, V44, V45 }

#[derive(Serialize)]
pub enum Record {
    A {
        text: String,
        h160: H160,
        h256: H256,
        suspect: Option<Suspect>,
        endpoint: Endpoint,
        maybe_endpoint: Option<Endpoint>,
        outcome: Result<H160, Fault>,
    },
}

type Sv = <serde_json::value::Serializer as Serializer>::SerializeStructVariant;
type Res = Result<(), serde_json::Error>;

/// Taking the address keeps the String instance out of line with its arguments by reference.
pub static TEXT_FIELD: [fn(&mut Sv, &'static str, &String) -> Res; 1] = [<Sv as SerializeStructVariant>::serialize_field::<String>];

#[inline(never)]
pub fn to_value(r: &Record) -> serde_json::Value {
    serde_json::to_value(r).unwrap()
}

fn main() {
    let r = std::hint::black_box(None::<Record>);
    if let Some(r) = r.as_ref() {
        std::hint::black_box(to_value(r));
    }
    std::hint::black_box(&TEXT_FIELD);
}
