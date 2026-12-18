use std::{collections::btree_map::IntoIter, hint::black_box, ptr::drop_in_place};
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
type Key = [u8; 20];
#[repr(C)]
pub struct Subscriber(pub up::Sender, pub u64);
type Row = (Key, Subscriber);
type Iter = IntoIter<Key, Subscriber>;
#[inline(never)]
fn walk(rows: Iter, each: fn(Row)) {
    rows.for_each(each)
}
fn main() {
    black_box(up::pair as *const ());
    black_box(up::is_closed as *const ());
    black_box(walk as *const ());
    black_box(drop_in_place::<Iter> as *const ());
    black_box(drop_in_place::<[Row]> as *const ());
}
const _: () = {
    assert!(std::mem::size_of::<up::Payload>() == 24);
    assert!(std::mem::size_of::<Subscriber>() == 16);
    assert!(std::mem::size_of::<Row>() == 40);
};
