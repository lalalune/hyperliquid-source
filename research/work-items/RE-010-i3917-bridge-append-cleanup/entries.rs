#[inline(never)]
pub fn entries<A: Ord>(v: std::collections::BTreeMap<A, ()>) -> Vec<(A, ())> {
    v.into_iter().collect()
}
fn main() {
    use std::hint::black_box;
    black_box(record as *const ());
    black_box(promote as *const ());
    black_box(entries::<Digest> as *const ());
    black_box(entries::<NoVoter> as *const ());
}
