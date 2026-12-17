pub mod tag95_native;
pub mod tag95_payload;
use tag95_payload::Payload;
type Key = [u8; 20];
#[inline(never)]
pub fn dispose() -> unsafe fn(*mut Payload) {
    std::ptr::drop_in_place::<Payload>
}
#[inline(never)]
pub fn drain(p: std::collections::btree_map::IntoIter<Key, u64>) {
    drop(p);
}
#[inline(never)]
pub fn advance(p: &mut std::collections::btree_map::IntoIter<Key, u64>) -> Option<(Key, u64)> {
    p.next()
}
