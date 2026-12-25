use book_ser::{Called, Copies, Folded, User};
use rmp_serde::Serializer;
use serde::Serialize;
use std::hint::black_box;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

pub struct Perp;
pub struct Spot;

type Own = Serializer<Vec<u8>>;

fn rows<M: Copies>() {
    black_box(<Vec<(u64, User<M>)> as Serialize>::serialize::<&mut Own> as fn(_, _) -> _);
    black_box(<User<M> as Serialize>::serialize::<&mut Own> as fn(_, _) -> _);
    black_box(rmp_serde::to_vec_named::<Vec<(u64, User<M>)>> as fn(_) -> _);
    black_box(rmp_serde::to_vec::<Vec<(u64, User<M>)>> as fn(_) -> _);
}

fn pretty<M: Copies>(rows: &Vec<(u64, User<M>)>, to: &mut Vec<u8>) {
    serde_json::to_writer_pretty(to, rows).unwrap();
}

fn main() {
    rows::<Folded<Perp>>();
    rows::<Folded<Spot>>();
    rows::<Called<Perp>>();
    rows::<Called<Spot>>();
    black_box(pretty::<Folded<Perp>> as fn(_, _) -> _);
    black_box(pretty::<Folded<Spot>> as fn(_, _) -> _);
    black_box(pretty::<Called<Perp>> as fn(_, _) -> _);
    black_box(pretty::<Called<Spot>> as fn(_, _) -> _);
}
