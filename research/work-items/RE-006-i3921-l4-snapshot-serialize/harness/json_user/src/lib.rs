// MIT. Indented JSON encodings of the L4 snapshots.
#![forbid(unsafe_code)]
use l4_types::{others, Books, Row, Snapshot};
use serde::{Serialize, Serializer};

pub struct Seq<'a, O>(&'a Books<O>);
impl<O: Serialize> Serialize for Seq<'_, O> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(self.0)
    }
}

#[inline(never)]
fn pretty<T: Serialize>(v: &T) -> Vec<u8> {
    serde_json::to_vec_pretty(v).unwrap()
}
/// Keeps one encoder instance as a function of its own, with a use besides its only direct caller.
fn pin<T: Serialize>() {
    type Json<'a> = serde_json::Serializer<&'a mut Vec<u8>, serde_json::ser::PrettyFormatter<'a>>;
    let f: fn(&T, &'static mut Json<'static>) -> serde_json::Result<()> = T::serialize;
    std::hint::black_box(f);
}
/// Byte buffers are not the only growing vectors, so the shared reserve helper keeps its size arguments.
pub fn grow(n: usize) -> usize {
    #[inline(never)]
    fn push<T: Clone>(v: &mut Vec<T>, x: T, n: usize) -> usize {
        v.push(x);
        v.reserve(n);
        v.capacity()
    }
    push(&mut vec![], 1u16, n) + push(&mut vec![], 1u32, n) + push(&mut vec![], 1u64, n) + push(&mut vec![], [1u64; 3], n) + push(&mut vec![], [1u64; 4], n)
}
pub fn run(a: &Books<l4_types::order::Order>, b: &Books<l4_types::order::OrderWithPriority>, n: &others::Nested, o: &others::Outer) -> usize {
    pin::<Row<l4_types::order::Order>>();
    pin::<Row<l4_types::order::OrderWithPriority>>();
    pin::<Snapshot<l4_types::order::Order>>();
    pin::<Snapshot<l4_types::order::OrderWithPriority>>();
    // A filled vector adds the vec! allocation path; without it the JSON unit is split differently.
    let mut filled = vec![1u64; 9];
    std::hint::black_box(&mut filled);
    grow(std::hint::black_box(3)) + pretty(&Seq(a)).len() + pretty(&Seq(b)).len() + pretty(n).len() + pretty(o).len()
}
