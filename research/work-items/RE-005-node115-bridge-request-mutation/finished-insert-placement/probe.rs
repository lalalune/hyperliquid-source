use std::collections::VecDeque;
type Row = [u64; 6];
pub fn insert(q: &mut VecDeque<Row>, i: usize, v: Row) {
    q.insert(i, v);
    q.push_back(v);
    q.push_front(v);
}
pub fn expose() {
    std::hint::black_box(VecDeque::<Row>::insert as fn(&mut VecDeque<Row>, usize, Row));
}
