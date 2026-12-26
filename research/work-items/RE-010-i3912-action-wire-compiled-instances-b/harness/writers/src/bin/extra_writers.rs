use node115_alt_trading_action_serialize::Action;
use rmp_serde::{encode::Error, Serializer};
use serde::Serialize;
use std::{fs::File, hint::black_box, io::BufWriter};

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn rmp_compact(a: &Action) -> Result<Vec<u8>, Error> {
    rmp_serde::to_vec(a)
}
fn rmp_owned_compact(a: &Action) -> Result<Vec<u8>, Error> {
    let mut s = Serializer::new(Vec::new());
    a.serialize(&mut s)?;
    Ok(s.into_inner())
}
fn rmp_file_named(a: &Action, f: File) -> Result<(), Error> {
    let mut w = BufWriter::new(f);
    rmp_serde::encode::write_named(&mut w, a)
}
fn rmp_file_compact(a: &Action, f: File) -> Result<(), Error> {
    let mut w = BufWriter::new(f);
    rmp_serde::encode::write(&mut w, a)
}
fn json_file_compact(a: &Action, f: File) -> serde_json::Result<()> {
    serde_json::to_writer(BufWriter::new(f), a)
}
fn json_file_pretty(a: &Action, f: File) -> serde_json::Result<()> {
    serde_json::to_writer_pretty(BufWriter::new(f), a)
}
fn json_string(a: &Action) -> serde_json::Result<String> {
    serde_json::to_string(a)
}

fn main() {
    black_box(rmp_compact as fn(&_) -> _);
    black_box(rmp_owned_compact as fn(&_) -> _);
    black_box(rmp_file_named as fn(&_, _) -> _);
    black_box(rmp_file_compact as fn(&_, _) -> _);
    black_box(json_file_compact as fn(&_, _) -> _);
    black_box(json_file_pretty as fn(&_, _) -> _);
    black_box(json_string as fn(&_) -> _);
}
