#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
use std::collections::BTreeSet;
use std::sync::LazyLock;
#[allow(dead_code)]
mod sets {
    include!("../../../RE-010-node115-chain-ext-address-sets/probe/src/main.rs");
}
type Keys = BTreeSet<sets::Address>;
static BASE: LazyLock<Keys> = LazyLock::new(sets::set2);
const EXTRA: sets::Address = [
    0x66, 0xbe, 0x52, 0xec, 0x79, 0xf8, 0x29, 0xcc, 0x88, 0xe5, 0x77, 0x8a, 0x25, 0x5e, 0x2c, 0xb9,
    0x49, 0x27, 0x98, 0xfd,
];
#[inline(never)]
fn expanded() -> Keys {
    BASE.clone()
        .into_iter()
        .chain(std::iter::once(EXTRA))
        .collect()
}
static WRAPPER: LazyLock<Keys> = LazyLock::new(expanded);
fn main() {
    std::hint::black_box(tag3::from_slice);
    std::hint::black_box(&*WRAPPER);
}

#[test]
fn extends_only_the_clone() {
    let original = sets::set2();
    assert_eq!(original.len(), 4);
    assert!(!original.contains(&EXTRA));
    let mut keys: Vec<_> = original.iter().copied().collect();
    keys.push(EXTRA);
    assert_eq!(*WRAPPER, tag3::from_slice(&keys));
    assert_eq!(WRAPPER.len(), 5);
    assert_eq!(*BASE, original);
    assert!(std::ptr::eq(&*WRAPPER, LazyLock::force(&WRAPPER)));
}
