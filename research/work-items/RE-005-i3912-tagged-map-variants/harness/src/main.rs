use std::hint::black_box;
use tagged_map_variants::*;
#[inline(never)]
fn both<T: serde::Serialize>(v: T) {
    let v = black_box(v);
    let _ = black_box(serde_json::to_vec(&v));
    let _ = black_box(serde_json::to_vec_pretty(&v));
}
fn main() {
    both(Action::VoteGlobal(Vote::Word(1)));
    both(Vote::Word(1));
    both(Deploy::Word(1));
    let mut v: (Vec<u32>, Vec<[u64; 3]>) = black_box(Default::default());
    grow(&mut v.0, &mut v.1, black_box(3));
    black_box(v);
}
