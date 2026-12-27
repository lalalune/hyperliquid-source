#![forbid(unsafe_code)]
use dep::*;
use std::collections::hash_map::{Entry, OccupiedEntry, VacantEntry};
use std::{
    collections::HashMap,
    hash::{BuildHasher, DefaultHasher, Hasher},
    sync::atomic::Ordering,
};

#[derive(Clone)]
pub struct FoldState(u64);

impl Default for FoldState {
    #[inline(always)]
    fn default() -> Self {
        let seed = gen_seed();
        if GLOBAL_SEED_STORAGE.status.load(Ordering::Acquire) != 2 {
            init_slow()
        }
        Self(seed)
    }
}

// Map helper bodies are outside this window. Use a standard keyed adapter here.
impl BuildHasher for FoldState {
    type Hasher = DefaultHasher;
    fn build_hasher(&self) -> DefaultHasher {
        let mut h = DefaultHasher::new();
        h.write_u64(self.0);
        h
    }
}

type Slots = HashMap<U256, U256, FoldState>;
type Transient = HashMap<Address, Slots, FoldState>;
#[repr(C)]
#[derive(Default)]
// Only the journal at +0x18 and transient map at +0xf0 are identified.
pub struct JournalInner {
    prefix: [u64; 3],
    journal: Vec<JournalEntry>,
    middle: [u64; 24],
    transient: Transient,
}

#[inline(never)]
// Model the hash table entry boundary and the conversion to the public Entry.
fn entry(t: &mut Transient, a: Address) -> OuterEntry<'_> {
    match t.entry(a) {
        Entry::Occupied(o) => OuterEntry::Occupied(o),
        Entry::Vacant(v) => OuterEntry::Vacant(v),
    }
}

enum OuterEntry<'a> {
    Occupied(OccupiedEntry<'a, Address, Slots>),
    Vacant(VacantEntry<'a, Address, Slots>),
}

#[inline(never)]
// Keep borrowed lookup inputs opaque to preserve the caller-owned copies.
fn get_mut<'a>(t: &'a mut Transient, a: &mut Address) -> Option<&'a mut Slots> {
    t.get_mut(std::hint::black_box(a))
}

#[inline(never)]
fn remove(t: &mut Slots, k: &mut U256) -> Option<U256> {
    t.remove(std::hint::black_box(k))
}

#[inline(never)]
fn insert(t: &mut Slots, k: &mut U256, v: U256) -> Option<U256> {
    t.insert(*std::hint::black_box(k), v)
}

impl JournalInner {
    // Transient writes preserve the old value for rollback. A zero removes the slot.
    #[inline(never)]
    pub fn tstore(&mut self, address: Address, key: U256, value: U256) {
        let change = if value == U256([0; 4]) {
            erase(&mut self.transient, address, key)
        } else {
            let old = store(&mut self.transient, address, key, value).unwrap_or_default();
            if old != value {
                Some(old)
            } else {
                None
            }
        };
        if let Some(had_value) = change {
            self.journal.push(JournalEntry::TransientStorageChange {
                address,
                key,
                had_value,
            });
        }
    }
}

#[inline(always)]
fn erase(t: &mut Transient, mut a: Address, mut k: U256) -> Option<U256> {
    let slots = get_mut(t, &mut a)?;
    remove(slots, &mut k)
}

#[inline(always)]
fn store(t: &mut Transient, a: Address, mut k: U256, v: U256) -> Option<U256> {
    let e = match entry(t, a) {
        OuterEntry::Occupied(base) => Entry::Occupied(base),
        OuterEntry::Vacant(base) => Entry::Vacant(base),
    };
    let slots = e.or_default();
    insert(slots, &mut k, v)
}

fn main() {
    std::hint::black_box(JournalInner::tstore as fn(_, _, _, _));
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{offset_of, size_of};

    const A: Address = Address([0x41; 20]);
    const B: Address = Address([0x42; 20]);
    const K: U256 = U256([1, 2, 3, 4]);
    const V: U256 = U256([0, 0, 0, 1 << 63]);
    const ZERO: U256 = U256([0; 4]);

    fn change(address: Address, key: U256, had_value: U256) -> JournalEntry {
        JournalEntry::TransientStorageChange {
            address,
            key,
            had_value,
        }
    }

    #[test]
    fn target_layout() {
        assert_eq!(offset_of!(JournalInner, journal), 24);
        assert_eq!(offset_of!(JournalInner, transient), 240);
        assert_eq!(size_of::<JournalEntry>(), 88);
        assert_eq!(size_of::<(Address, Slots)>(), 64);
        assert_eq!(size_of::<Slots>(), 40);
        assert_eq!(size_of::<Option<U256>>(), 40);
        assert_eq!(size_of::<OuterEntry<'_>>(), 40);
        assert_eq!(offset_of!(GlobalSeed, status), 48);
    }

    #[test]
    fn absent_zero_does_not_create_an_account() {
        let mut j = JournalInner::default();
        j.tstore(A, K, ZERO);
        assert!(j.transient.is_empty());
        assert!(j.journal.is_empty());
    }

    #[test]
    fn insert_repeat_replace_and_remove() {
        let mut j = JournalInner::default();
        j.tstore(A, K, V);
        assert_eq!(j.transient[&A][&K], V);
        j.tstore(A, K, V);
        assert_eq!(j.journal, [change(A, K, ZERO)]);
        j.tstore(A, K, K);
        assert_eq!(j.transient[&A][&K], K);
        j.tstore(A, K, ZERO);
        j.tstore(A, K, ZERO);
        assert!(j.transient[&A].is_empty());
        assert_eq!(
            j.journal,
            [change(A, K, ZERO), change(A, K, V), change(A, K, K)]
        );
    }

    #[test]
    fn distinct_keys_and_addresses() {
        let mut j = JournalInner::default();
        let mut high = K;
        high.0[3] ^= 1 << 63;
        j.tstore(A, K, V);
        j.tstore(B, K, K);
        j.tstore(A, high, K);
        j.tstore(A, K, ZERO);
        assert_eq!(j.transient[&B][&K], K);
        assert_eq!(j.transient[&A][&high], K);
        assert_eq!(j.journal.last(), Some(&change(A, K, V)));
    }

    #[test]
    fn remove_records_even_present_zero() {
        let mut j = JournalInner::default();
        j.transient.entry(A).or_default().insert(K, ZERO);
        j.tstore(A, K, ZERO);
        assert_eq!(j.journal, [change(A, K, ZERO)]);
        assert!(!j.transient[&A].contains_key(&K));
    }

    #[test]
    fn growth_and_all_limbs() {
        let mut j = JournalInner::default();
        let mut prev = ZERO;
        for i in 0..128 {
            let mut v = ZERO;
            v.0[i % 4] = 1 << (i / 4);
            j.tstore(B, ZERO, v);
            assert_eq!(j.journal[i], change(B, ZERO, prev));
            prev = v;
        }
        assert_eq!(j.transient[&B][&ZERO], prev);
        assert_eq!(j.journal.len(), 128);
    }
}
