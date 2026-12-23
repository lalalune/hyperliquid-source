pub fn release(v: Orders) {
    drop(v)
}
pub fn clear_more(a: Additional) {
    drop(a)
}
pub fn clear_set(a: BTreeSet<usize>) {
    drop(a)
}
pub fn release_all(v: Vec<Orders>) {
    drop(v)
}
const _: () = assert!(std::mem::size_of::<Payload>() == 216);
const _: () = {
    use std::mem::{offset_of, size_of};
    assert!(size_of::<Orders>() == 88 && size_of::<Option<Orders>>() == 88);
    assert!(offset_of!(Orders, indices) == 64);
    assert!(offset_of!(Orders, first) == 0);
    assert!(offset_of!(Orders, additional) == 32);
};
