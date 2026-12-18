use serde::ser::SerializeMap;
use serde_json::ser::{Compound, PrettyFormatter};
use std::{collections::VecDeque, hint::black_box};
type Fields<'a> = Compound<'a, &'a mut Vec<u8>, PrettyFormatter<'a>>;
fn compact(s: &mut serde_json::Serializer<&mut Vec<u8>>, v: u64) -> serde_json::Result<()> {
    serde::Serializer::serialize_u64(s, v)
}
fn collect(
    s: &mut serde_json::Serializer<&mut Vec<u8>, PrettyFormatter>,
    ip: &std::net::Ipv4Addr,
) -> serde_json::Result<()> {
    serde::Serializer::collect_str(s, ip)
}
fn main() {
    black_box(collect as *const ());
    black_box(compact as *const ());
    black_box(Fields::serialize_entry::<str, VecDeque<Qid>> as *const ());
    black_box(Fields::serialize_entry::<str, String> as *const ());
    black_box(Vec::<u64>::reserve as *const ());
}
#[global_allocator]
static GLOBAL: jem_abi::Jemalloc = jem_abi::Jemalloc;

#[derive(serde::Serialize)]
struct Qid(u64);

#[test]
fn extremes() {
    let mut q = VecDeque::with_capacity(2);
    q.push_back(Qid(42));
    q.push_back(Qid(0));
    q.pop_front();
    q.push_back(Qid(u64::MAX));
    assert_eq!(q.as_slices().1.len(), 1);
    assert_eq!(
        serde_json::to_string_pretty(&q).unwrap(),
        "[\n  0,\n  18446744073709551615\n]"
    );
}
