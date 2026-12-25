// MIT. The iterator owns pairs, including any unconsumed suffix.
type Row = BlockAndReceipts;
type Pair = (u64, Row);
const _: () = {
    assert!(size_of::<Row>() == 992);
    assert!(size_of::<Pair>() == 1000);
    assert!(std::mem::offset_of!(Pair, 1) == 8);
};

#[inline(never)]
fn project<F: FnMut(Pair) -> Row>(rows: std::iter::Map<std::vec::IntoIter<Pair>, F>) -> Vec<Row> {
    rows.collect()
}

pub fn main() {
    use std::hint::black_box;
    keep();
    black_box(std::ptr::drop_in_place::<Row> as unsafe fn(*mut Row));
    let rows = black_box(Vec::<Pair>::new().into_iter()).map(|(_, row)| row);
    #[cfg(not(direct))]
    let collect = black_box(project as fn(_) -> _);
    #[cfg(direct)]
    let collect = project;
    black_box(collect(rows));
}
