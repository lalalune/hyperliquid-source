use rmp_serde::{encode::Error, Serializer};
use serde::Serialize;
use std::{fs::File, hint::black_box, io::BufWriter};
use transport_state_types::*;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn rmp_compact<T: Serialize>(a: &T) -> Result<Vec<u8>, Error> {
    rmp_serde::to_vec(a)
}
fn rmp_named<T: Serialize>(a: &T) -> Result<Vec<u8>, Error> {
    rmp_serde::to_vec_named(a)
}
fn rmp_owned<T: Serialize>(a: &T) -> Result<Vec<u8>, Error> {
    let mut s = Serializer::new(Vec::new());
    a.serialize(&mut s)?;
    Ok(s.into_inner())
}
fn rmp_owned_named<T: Serialize>(a: &T) -> Result<Vec<u8>, Error> {
    let mut s = Serializer::new(Vec::new()).with_struct_map();
    a.serialize(&mut s)?;
    Ok(s.into_inner())
}
fn json_compact<T: Serialize>(a: &T) -> serde_json::Result<Vec<u8>> {
    serde_json::to_vec(a)
}
fn json_pretty<T: Serialize>(a: &T) -> serde_json::Result<Vec<u8>> {
    serde_json::to_vec_pretty(a)
}
fn json_file<T: Serialize>(a: &T, f: File) -> serde_json::Result<()> {
    serde_json::to_writer(BufWriter::new(f), a)
}
fn json_file_pretty<T: Serialize>(a: &T, f: File) -> serde_json::Result<()> {
    serde_json::to_writer_pretty(BufWriter::new(f), a)
}
fn rmp_file<T: Serialize>(a: &T, f: File) -> Result<(), Error> {
    rmp_serde::encode::write_named(&mut BufWriter::new(f), a)
}
fn all<T: Serialize>() {
    black_box(rmp_compact as fn(&T) -> _);
    black_box(rmp_named as fn(&T) -> _);
    black_box(rmp_owned as fn(&T) -> _);
    black_box(rmp_owned_named as fn(&T) -> _);
    black_box(json_compact as fn(&T) -> _);
    black_box(json_pretty as fn(&T) -> _);
    black_box(json_file as fn(&T, _) -> _);
    black_box(json_file_pretty as fn(&T, _) -> _);
    black_box(rmp_file as fn(&T, _) -> _);
}
/// The node also writes displayed values, which keeps the string body writer a shared function.
struct Displayed(u64);
impl Serialize for Displayed {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(&self.0)
    }
}
fn keys(rows: &[(u64, Side)]) -> Vec<u64> {
    rows.iter().map(|row| row.0).collect()
}
fn main() {
    black_box(keys as fn(&_) -> _);
    all::<Displayed>();
    all::<(Displayed, u64)>();
    all::<Root>();
    all::<GossipPriorityGasAuctions>();
    all::<GossipPriorityGasAuction>();
    all::<GasAuction>();
    all::<BucketGuard>();
    all::<DutchAuction>();
    all::<OtherAuction>();
    all::<Wei>();
    all::<(Wei, u64)>();
    all::<Option<GasAuction>>();
    all::<NodeIp>();
    all::<Option<NodeIp>>();
    all::<Vec<NodeIp>>();
    all::<(u64, NodeIp)>();
    all::<Side>();
    all::<Option<Side>>();
    all::<(Side, u64)>();
    all::<SideRow>();
    all::<Vec<Side>>();
    all::<Sv>();
    all::<(Sv, u64)>();
    all::<Option<Sv>>();
    all::<Vec<Sv>>();
}
