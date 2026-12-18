enum Rows {
    Ring(std::collections::vec_deque::IntoIter<(u64, Bundle)>),
    Tree(std::collections::btree_map::IntoIter<u64, Bundle>),
}
impl Iterator for Rows {
    type Item = (u64, Bundle);
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Rows::Ring(i) => i.next(),
            Rows::Tree(i) => i.next(),
        }
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        match self {
            Rows::Ring(i) => i.size_hint(),
            Rows::Tree(i) => i.size_hint(),
        }
    }
}
#[inline(never)]
fn consume(rows: Rows, witness: &u64) -> Vec<Bundle> {
    rows.enumerate()
        .map(|(_i, (_k, b))| {
            let _ = witness;
            b
        })
        .collect()
}

const _: () = {
    assert!(size_of::<Rows>() == 72);
    assert!(size_of::<Bundle>() == 56);
    assert!(size_of::<Item>() == 64);
};
