// MIT. Compile-only layout probe.
#![allow(dead_code)]
include!("allocator.rs");
mod l1map;
type Tree = std::collections::BTreeMap<crate::KeyKind, crate::KeyKind>;
#[unsafe(no_mangle)]
pub fn replace(t: &mut Tree, k: crate::KeyKind, v: crate::KeyKind) -> Option<crate::KeyKind> {
    t.insert(k, v)
}
#[unsafe(no_mangle)]
pub fn erase(t: &mut Tree, k: crate::KeyKind) -> Option<crate::KeyKind> {
    t.remove(&k)
}
#[unsafe(no_mangle)]
pub fn modify(t: &mut Tree, k: crate::KeyKind) -> Option<&mut crate::KeyKind> {
    t.get_mut(&k)
}
#[unsafe(no_mangle)]
pub fn direct(t: &mut Tree, k: crate::KeyKind) -> &mut crate::KeyKind {
    t.entry(k).or_default()
}
#[derive(Clone, Copy, Default, Eq, PartialEq)]
pub struct KeyKind([u64; 4]);
impl PartialOrd for KeyKind {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}
impl Ord for KeyKind {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        let mut borrow = false;
        let mut union = 0;
        for i in 0..4 {
            let (r, b) = self.0[i].borrowing_sub(other.0[i], borrow);
            union |= r;
            borrow = b;
        }
        if union == 0 {
            std::cmp::Ordering::Equal
        } else if borrow {
            std::cmp::Ordering::Less
        } else {
            std::cmp::Ordering::Greater
        }
    }
}
