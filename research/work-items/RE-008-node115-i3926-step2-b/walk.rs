// MIT. Consensus #115. The only fields needed here are block transactions,
// certificate links, their round words and the two bounds in Store.
#![allow(dead_code)]
#[path = "map.rs"]
mod l1_map;
use l1_map::L1Map;
use std::{collections::BTreeSet, sync::LazyLock};
#[cfg(not(replay))]
mod alloc_shim;
#[cfg(not(replay))]
static ARGUMENTS: LazyLock<String> = LazyLock::new(String::new);
#[cfg(replay)]
static ARGUMENTS: LazyLock<String> = LazyLock::new(|| {
    record(0);
    String::new()
});

pub type Key = [u8; 32];
include!("types.rs");
impl Block {
    fn round(&self) -> u64 {
        let r = match &self.1 {
            Parent::Simple(q) => q.1[2],
            Parent::Composite(p) => p.0.2,
        };
        r.saturating_add(1)
    }
    fn link(&self) -> &Qc {
        match &self.1 {
            Parent::Simple(q) => q,
            Parent::Composite(p) => p.1.as_ref().unwrap_or(&p.0.0),
        }
    }
}
#[repr(C)]
pub struct Store {
    prefix: [u64; 65],
    pending: L1Map<Key, Block>,
    gap: [u64; 20],
    committed: u64,
    zero: u64,
}
const _: () = {
    assert!(size_of::<Block>() == 376);
    assert!(size_of::<(Key, Block)>() == 408);
    assert!(std::mem::offset_of!(Store, pending) == 0x208);
    assert!(std::mem::offset_of!(Store, committed) == 0x2c8);
    assert!(std::mem::offset_of!(Store, zero) == 0x2d0);
    assert!(std::mem::offset_of!(Qc, 2) == 0x48);
};

// A missing map entry is distinct from a chain ending at the zero key.
#[inline(always)]
fn lookup(store: &Store, key: Key) -> Option<(u64, Option<&Block>)> {
    let (round, block) = if key == [0; 32] {
        (store.zero, None)
    } else {
        let Some(block) = store.pending.get(&key) else {
            LazyLock::force(&ARGUMENTS);
            return None;
        };
        (block.round(), Some(block))
    };
    Some((round, block))
}

// Only finite parent chains are in scope.
#[inline(never)]
fn walk(store: &Store, first: &Qc) -> Result<BTreeSet<Key>, Key> {
    let mut set = BTreeSet::new();
    let mut key = first.2;
    loop {
        let Some((round, block)) = lookup(store, key) else {
            return Err(key);
        };
        if round <= store.committed {
            if round == store.committed {
                return Ok(set);
            }
            return Err(key);
        }
        let Some(block) = block else { return Err(key) };
        for tx in &block.0 {
            set.insert(*tx);
        }
        key = block.link().2;
    }
}
#[unsafe(no_mangle)]
pub fn probe(s: &Store, c: &Qc) -> Result<BTreeSet<Key>, Key> {
    walk(s, c)
}
#[cfg(replay)]
include!("cases.rs");
