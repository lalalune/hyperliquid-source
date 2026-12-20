use std::collections::{btree_map, vec_deque};
#[repr(C)]
// Only the arrival at +0 survives the projection. Preserve the 88-byte value.
pub struct Arrival {
    pub time: Stamp,
    pub padding: u32,
    pub rest: [u64; 9],
}
// The map iterates two disjoint slices or one tree. Forward the lower
// size hint so Vec can reserve space for the first and remaining pairs.
pub enum Records<'a> {
    Ring(vec_deque::Iter<'a, (Key, Arrival)>),
    Tree(btree_map::Iter<'a, Key, Arrival>),
}
impl<'a> Iterator for Records<'a> {
    type Item = (&'a Key, &'a Stamp);
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Ring(i) => i.next().map(|(k, a)| (k, &a.time)),
            Self::Tree(i) => i.next().map(|(k, a)| (k, &a.time)),
        }
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        match self {
            Self::Ring(i) => i.size_hint(),
            Self::Tree(i) => i.size_hint(),
        }
    }
}
pub type TimeEntry<'a> = (&'a Key, &'a Stamp);
#[inline(never)]
pub fn gather(rows: Records<'_>) -> Vec<TimeEntry<'_>> {
    rows.collect()
}
#[inline(never)]
pub fn order(v: &mut [TimeEntry<'_>]) {
    v.sort_by(|a, b| a.1 .0.cmp(&b.1 .0))
}
pub type Count = (&'static str, u64);
pub type Counts = [Count; 6];
#[repr(transparent)]
pub struct Statistics<'a>(pub (&'static str, Counts, Vec<TimeEntry<'a>>));
impl Serialize for Statistics<'_> {
    #[inline(always)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        #[cfg(ordinary)]
        return self.0.serialize(s);
        #[cfg(not(ordinary))]
        s.sizes(&self.0)
    }
}
#[inline(never)]
pub fn report_at(liner: &mut Liner, now: NaiveDateTime, msg: &Statistics<'_>) {
    put(liner, &now, &(Stamp(now), msg))
}

#[inline(never)]
pub fn retain() {
    black_box(buffer as *const ());
    black_box(decimal as *const ());
    black_box(keys as *const ());
    black_box(gather as *const ());
    black_box(order as *const ());
    black_box(report_at as *const ());
    #[cfg(not(ordinary))]
    black_box(serde_json::ser::discard::<std::io::Error> as *const ());
}
