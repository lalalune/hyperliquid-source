type Key = crate::KeyKind;
type Val = crate::KeyKind;
type Map = L1Map<Key, Val>;
#[unsafe(no_mangle)]
pub fn update(m: &mut Map, k: Key, v: Val) {
    *m.entry(k).or_default() = v;
}
#[unsafe(no_mangle)]
pub fn fetch(m: &mut Map, k: Key) -> &mut Val {
    m.entry(k).or_insert(crate::KeyKind::default())
}
pub mod far {
    use super::*;
    #[unsafe(no_mangle)]
    pub fn push(m: &mut Map, k: Key, n: Key) {
        *m.entry(k).or_insert(n) = n;
    }
}
