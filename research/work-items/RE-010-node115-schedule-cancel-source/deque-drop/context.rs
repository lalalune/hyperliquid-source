pub fn rows() {
    use std::hint::black_box;
    type Row = (u64, Payload);
    type Ring = VecDeque<Row>;
    type Iter = std::collections::btree_map::IntoIter<u64, Payload>;
    black_box(Iter::next as fn(&mut Iter) -> Option<Row>);
    black_box(Iter::next_back as fn(&mut Iter) -> Option<Row>);
    fn keep<T>() { std::hint::black_box(std::ptr::drop_in_place::<T> as unsafe fn(*mut T)); }
    keep::<Ring>();
    keep::<Option<Ring>>();
    keep::<Result<Ring, u64>>();
    keep::<Result<Ring, Payload>>();
    keep::<Vec<Row>>();
    keep::<PayloadFields>();
    keep::<Payload>();
    keep::<Additional>();
}
