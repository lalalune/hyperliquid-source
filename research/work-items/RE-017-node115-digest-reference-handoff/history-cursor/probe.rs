#[allow(dead_code)]
pub enum Bucket {
    Flat(VecDeque<Row>),
    Tree(BTreeMap<[u64; 4], Nested>),
}
#[repr(C)]
pub struct History(Bucket, [u64; 5]);
#[no_mangle]
pub fn drain() -> unsafe fn(*mut IntoIter<u64, History>) {
    core::ptr::drop_in_place
}
#[no_mangle]
pub fn forward(i: &mut IntoIter<u64, History>) -> Option<(u64, History)> {
    i.next()
}
