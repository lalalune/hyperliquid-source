// MIT. Consensus #115 0x2e20b00 (1,519 B). Revision of the step2-b walk:
// the zero test reads the caller's key, the search uses a block-scoped copy
// that dies before the round load, Store+0x2d0 is read eagerly by map_or, the
// LazyLock miss is forced in walk and set insertion is an inlined helper.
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
// The copy `k` must end before Block::round so the block+0x18 tag load is
// reused on the empty-transaction edge (target 0x2e20fdd).
#[inline(always)]
fn lookup<'a>(store: &'a Store, key: &Key) -> Option<(u64, Option<&'a Block>)> {
    let block = {
        let k = *key;
        if *key == [0; 32] {
            None
        } else {
            let Some(block) = store.pending.get(&k) else {
                return None;
            };
            Some(block)
        }
    };
    Some((block.map_or(store.zero, Block::round), block))
}

#[inline(always)]
fn collect(set: &mut BTreeSet<Key>, txs: &[Key]) {
    for tx in txs {
        set.insert(*tx);
    }
}

// Only finite parent chains are in scope.
#[inline(never)]
fn walk(store: &Store, first: &Qc) -> Result<BTreeSet<Key>, Key> {
    let mut set = BTreeSet::new();
    let mut key = first.2;
    loop {
        let Some((round, block)) = lookup(store, &key) else {
            LazyLock::force(&ARGUMENTS);
            return Err(key);
        };
        if round <= store.committed {
            if round == store.committed {
                return Ok(set);
            }
            return Err(key);
        }
        let Some(block) = block else { return Err(key) };
        collect(&mut set, &block.0);
        key = block.link().2;
    }
}
#[unsafe(no_mangle)]
pub fn probe(s: &Store, c: &Qc) -> Result<BTreeSet<Key>, Key> {
    walk(s, c)
}
#[cfg(replay)]
include!("cases.rs");
