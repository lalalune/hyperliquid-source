type Key = crate::KeyKind;
type Val = Vec<u64>;
type Map = L1Map<Key, Val>;
#[unsafe(no_mangle)]
pub fn update(m: &mut Map, k: Key, v: Val) {
    *m.entry(k).or_default() = v;
}
#[unsafe(no_mangle)]
pub fn fetch(m: &mut Map, k: Key) -> &mut Val {
    m.entry(k).or_insert(Vec::new())
}
pub mod far {
    use super::*;
    #[unsafe(no_mangle)]
    pub fn push(m: &mut Map, k: Key, n: u64) {
        m.entry(k).or_insert(Vec::new()).push(n);
    }
}
