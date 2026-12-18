use std::{collections::BTreeMap,hint::black_box};
#[global_allocator] static A:tikv_jemallocator::Jemalloc=tikv_jemallocator::Jemalloc;
pub enum Rows { Tree(BTreeMap<u64,[u64;6]>), Flat(std::collections::VecDeque<(u64,[u64;6])>) }
#[repr(C)] pub struct Timed([u64;2],Rows);
fn main(){black_box(std::ptr::drop_in_place::<BTreeMap<u64,[u64;6]>> as unsafe fn(*mut BTreeMap<u64,[u64;6]>));black_box(std::ptr::drop_in_place::<Timed> as unsafe fn(*mut Timed));}
