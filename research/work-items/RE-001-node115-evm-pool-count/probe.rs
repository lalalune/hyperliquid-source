// Node #115. A layout probe for counted replacement, with the existing
// vector-insertion control and its out-of-line payload destructor witness.
#[repr(C)]
pub struct Pool {
    rows: L1Map<Address, Vec<Item>>,
    count: usize,
}

#[cfg(wrapped)]
pub struct Batch(Vec<Item>);
#[cfg(not(wrapped))]
pub type Batch = Vec<Item>;

#[unsafe(no_mangle)]
#[inline(never)]
pub fn replace(pool: &mut Pool, owner: Address, incoming: Batch) {
    #[cfg(wrapped)]
    let n = incoming.0.len();
    #[cfg(not(wrapped))]
    let n = incoming.len();
    pool.count = pool.count.saturating_add(n);
    #[cfg(wrapped)]
    let incoming = incoming.0;
    if let Some(old) = pool.rows.insert(owner, incoming) {
        pool.count = pool.count.saturating_sub(old.len());
    }
}

const _: () = {
    assert!(size_of::<Item>() == 352);
    assert!(std::mem::offset_of!(Item, 1) == 16);
    assert!(size_of::<Batch>() == 24);
    assert!(std::mem::offset_of!(Pool, count) == 32);
};
