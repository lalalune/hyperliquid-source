//! Node #115, RE-008. Identity probe for the retired-signer writer 0x3c36ba0..0x3c374dd.
//! Independently authored, MIT. The state struct and payload types stand in for observed offsets and
//! row sizes only: history L1Map at +0x48 (80-byte rows), signer set at +0x180, owner L1Map at +0x1e8
//! (56-byte rows). LAZY stands in for the LazyLock at 0x64f01c0 (state 0x64f01d8), forced and not read.
#[cfg(not(test))]
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[allow(dead_code)]
mod base;
use base::L1Map;
use std::collections::BTreeSet;
use std::sync::LazyLock;

type Address = [u8; 20];

fn init() -> String { std::env::var("X").unwrap_or_default() }
static LAZY: LazyLock<String> = LazyLock::new(init);

#[repr(C)]
pub struct Staking {
    head: [u64; 9],
    history: L1Map<u64, [u64; 9]>,           // +0x48, 80-byte ring rows
    mid: [u64; 35],                          // +0x68
    retired: BTreeSet<Address>,              // +0x180
    gap: [u64; 10],                          // +0x198
    owners: L1Map<Address, (u64, Address)>,  // +0x1e8, 56-byte ring rows
}

#[inline]
fn last_key(m: &L1Map<u64, [u64; 9]>) -> Option<&u64> {
    match m {
        L1Map::Small(rows) => rows.back().map(|(k, _)| k),
        L1Map::Large(tree) => tree.last_key_value().map(|(k, _)| k),
    }
}

#[unsafe(no_mangle)]
#[inline(never)]
pub fn retire_signer(state: &mut Staking, validator: &Address, signer: &Address) {
    let last = last_key(&state.history).copied().unwrap_or(0);
    LazyLock::force(&LAZY);
    state.retired.insert(*signer);
    state.owners.insert(*signer, (last, *validator));
}

#[cfg(test)]
mod tests {
    use super::*;

    fn empty() -> Staking {
        Staking { head: [0; 9], history: L1Map::new(), mid: [0; 35], retired: BTreeSet::new(),
                  gap: [0; 10], owners: L1Map::new() }
    }

    #[test]
    fn layout() {
        assert_eq!(std::mem::offset_of!(Staking, history), 0x48);
        assert_eq!(std::mem::offset_of!(Staking, retired), 0x180);
        assert_eq!(std::mem::offset_of!(Staking, owners), 0x1e8);
        assert_eq!(size_of::<(Address, (u64, Address))>(), 0x38);
        assert_eq!(size_of::<(u64, [u64; 9])>(), 0x50);
    }

    #[test]
    fn writes_last_history_key_and_owner() {
        let mut s = empty();
        retire_signer(&mut s, &[1; 20], &[2; 20]);
        assert_eq!(s.owners.get(&[2; 20]), Some(&(0, [1; 20])));
        for k in [5u64, 3, 9] { s.history.insert(k, [0; 9]); }
        retire_signer(&mut s, &[3; 20], &[2; 20]);
        assert_eq!(s.owners.get(&[2; 20]), Some(&(9, [3; 20])));
        assert_eq!(s.retired.len(), 1);
        for k in 10..200u64 { s.history.insert(k, [0; 9]); }
        assert!(s.history.is_large());
        for i in 0..100u8 { retire_signer(&mut s, &[i; 20], &[i; 20]); }
        assert!(s.owners.is_large());
        assert_eq!(s.owners.get(&[7; 20]), Some(&(199, [7; 20])));
        assert_eq!(s.retired.len(), 100);
    }
}
