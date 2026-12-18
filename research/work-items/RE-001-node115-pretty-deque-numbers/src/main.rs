use serde::ser::SerializeMap;
use serde_json::ser::{Compound, PrettyFormatter};
use std::{collections::VecDeque, hint::black_box};

type Fields<'a> = Compound<'a, &'a mut Vec<u8>, PrettyFormatter<'a>>;
type Pretty<'a> = serde_json::Serializer<&'a mut Vec<u8>, PrettyFormatter<'a>>;
fn sequence(s: &mut Pretty, values: &VecDeque<Nonce>) -> serde_json::Result<()> {
    serde::Serializer::collect_seq(s, values)
}
fn collect(s: &mut Pretty, ip: &std::net::Ipv4Addr) -> serde_json::Result<()> {
    serde::Serializer::collect_str(s, ip)
}
fn main() {
    black_box(collect as *const ());
    black_box(sequence as *const ());
    black_box(Fields::serialize_entry::<str, VecDeque<Value>> as *const ());
    black_box(Fields::serialize_entry::<str, String> as *const ());
    black_box(Vec::<u64>::reserve as *const ());
}
#[global_allocator]
static GLOBAL: jem_abi::Jemalloc = jem_abi::Jemalloc;
struct Nonce(u64);
#[inline(never)]
fn write_nonce<S: serde::Serializer>(ser: S, n: &Nonce) -> Result<S::Ok, S::Error> {
    ser.serialize_u64(n.0)
}
impl serde::Serialize for Nonce {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        write_nonce(s, self)
    }
}
mod value {
    pub struct Value(pub u64);
    #[inline(never)]
    fn write_value<S: serde::Serializer>(ser: S, n: &u64) -> Result<S::Ok, S::Error> {
        ser.serialize_u64(*n)
    }
    impl serde::Serialize for Value {
        fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            write_value(s, &self.0)
        }
    }
}
use value::Value;
#[test]
fn wrapped() {
    let mut q = VecDeque::with_capacity(2);
    q.push_back(Nonce(3));
    q.push_back(Nonce(0));
    q.pop_front();
    q.push_back(Nonce(u64::MAX));
    assert_eq!(q.as_slices().1.len(), 1);
    assert_eq!(
        serde_json::to_string_pretty(&q).unwrap(),
        "[\n  0,\n  18446744073709551615\n]"
    );
    assert_eq!(
        serde_json::to_string_pretty(&VecDeque::from([Value(9999), Value(10000)])).unwrap(),
        "[\n  9999,\n  10000\n]"
    );
}
