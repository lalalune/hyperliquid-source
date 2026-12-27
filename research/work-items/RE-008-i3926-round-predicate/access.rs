type VoteTree<'a> = std::collections::btree_map::Iter<'a, [u8; 20], NaiveDateTime>;
#[inline(never)]
pub fn read_tree<'a>(it: &mut VoteTree<'a>) -> Option<(&'a [u8; 20], &'a NaiveDateTime)> {
    it.next()
}
#[inline(never)]
pub fn cursor() {
    std::hint::black_box(<VoteTree<'static> as Iterator>::next as *const ());
}

pub fn pair(track: &ema::EmaTracker) -> (f64, f64) {
    track.accumulators()
}
