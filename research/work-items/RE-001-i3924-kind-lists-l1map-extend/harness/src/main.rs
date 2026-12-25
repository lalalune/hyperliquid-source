//! Caller shape of node 0x2bf1e90 (call at 0x2bf2653): the three per-kind lists are zipped with
//! [Kind::A, Kind::B, Kind::C] and extended into an L1Map<Key, NonZeroU64>.
use up::*;

#[inline(never)]
pub fn build(m: &mut L1Map<Key, std::num::NonZeroU64>, s: &Lists) {
    m.extend(
        [Kind::A, Kind::B, Kind::C]
            .into_iter()
            .zip(s.lists.iter())
            .flat_map(|(k, v)| v.iter().map(move |&(a, b)| (Key::B(k, a), b))),
    );
}

fn main() {
    let mut m = L1Map { w: [0; 4], p: std::marker::PhantomData };
    let s: Lists = std::hint::black_box(Lists { lists: Default::default() });
    build(std::hint::black_box(&mut m), &s);
    std::hint::black_box(&m);
}
