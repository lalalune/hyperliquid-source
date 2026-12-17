use std::collections::BTreeMap;
#[unsafe(no_mangle)]
pub fn remove(map: &mut BTreeMap<u64, [u64; 8]>, key: u64) -> Option<[u64; 8]> {
    map.remove(&key)
}
#[unsafe(no_mangle)]
pub fn extract(map: &mut BTreeMap<u64, [u64; 8]>, key: u64) -> Option<(u64, [u64; 8])> {
    map.extract_if(.., |k, _| *k == key).next()
}
#[unsafe(no_mangle)]
pub fn pop(map: &mut BTreeMap<u64, [u64; 8]>) -> Option<(u64, [u64; 8])> {
    map.pop_first()
}
fn main() {
    std::hint::black_box((extract as *const (), remove as *const (), pop as *const ()));
    std::hint::black_box(BTreeMap::<u64, [u64; 8]>::remove_entry::<u64> as *const ());
}
