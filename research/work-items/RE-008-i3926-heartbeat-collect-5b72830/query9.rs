//! Compile-only collector. The sibling classifier supplies the three-pointer
//! environment, per-key lookup and time/ratio tests.
#[path = "status.rs"]
mod status;
use status::{Env, Key, Reason, classify};
use std::collections::{BTreeSet, btree_set};
type Fault = (Key, Reason);
struct Hits<'a>(btree_set::Iter<'a, Key>, Env<'a>);

impl Iterator for Hits<'_> {
    type Item = Fault;
    #[inline]
    fn next(&mut self) -> Option<Fault> {
        let mut capture = &self.1;
        self.0.find_map(move |k| classify(&mut capture, k))
    }
}

#[inline(never)]
fn gather(input: impl Iterator<Item = Fault>) -> Vec<Fault> {
    input.collect()
}

pub fn query<'a>(keys: &'a BTreeSet<Key>, ctx: Env<'a>) -> Vec<Fault> {
    gather(Hits(keys.iter(), ctx))
}

fn main() {
    std::hint::black_box(query as *const ());
    std::hint::black_box(status::contains as *const ());
}

const _: () = {
    use std::mem::{offset_of, size_of};
    assert!(size_of::<Hits>() == 96);
    assert!(offset_of!(Hits, 1) == 72);
    assert!(size_of::<Env>() == 24);
    assert!(size_of::<Fault>() == size_of::<Option<Fault>>());
    assert!(offset_of!(Fault, 1) == size_of::<Key>().next_multiple_of(8));
    assert!(size_of::<Fault>() == offset_of!(Fault, 1) + 16);
};
