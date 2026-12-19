//! Clean-room model of a three-argument limit update on a u64-keyed IndexMap at node #115 0x3694bb0 (MIT).
//! Type, field and function names are stand-ins; only the offsets, widths and control flow are evidenced.
#![forbid(unsafe_code)]
use indexmap::map::IndexMap;
use std::hint::black_box;

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

/// Three-state argument: keep the stored value, clear it, or set a new one (tags 0, 1, 2).
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub enum Update<T> {
    #[default]
    Keep,
    Clear,
    Set(T),
}

impl<T: Default> Update<T> {
    pub fn apply(self, cur: &mut T) {
        match self {
            Update::Keep => {}
            Update::Clear => *cur = T::default(),
            Update::Set(x) => *cur = x,
        }
    }

    /// None: keep; Some(new): store new (None for Clear).
    pub fn into_option(self) -> Option<Option<T>> {
        match self {
            Update::Keep => None,
            Update::Clear => Some(None),
            Update::Set(x) => Some(Some(x)),
        }
    }
}

/// 32-byte map value: optional word at +0 (tag, payload), lower bound at +0x10, upper bound at +0x18 (0 = none).
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Limits {
    pub extra: Option<u64>,
    pub lo: u64,
    pub hi: u64,
}

/// u8 error enum: Ok(()) takes the first free tag 0x11, the only error produced here is tag 4.
#[derive(Debug, PartialEq)]
pub enum LimitError {
    E0, E1, E2, E3, UpperBelowLower, E5, E6, E7, E8, E9, E10, E11, E12, E13, E14, E15, E16,
}

/// Owner: two words, then the map at +0x10 (its hasher keys at +0x48 and +0x50).
#[repr(C)]
pub struct Owner {
    _before: [u64; 2],
    pub limits: IndexMap<u64, Limits>,
}

impl Owner {
    pub fn new() -> Self {
        Owner { _before: [0; 2], limits: IndexMap::new() }
    }

    /// 0x3694bb0: the entry is created first (default) and stays even when the bounds are rejected.
    #[inline(never)]
    pub fn update(&mut self, key: u64, lo: Update<u64>, hi: Update<u64>, extra: Update<u64>) -> Result<(), LimitError> {
        let v = self.limits.entry(key).or_default();
        let mut new = *v;
        lo.apply(&mut new.lo);
        hi.apply(&mut new.hi);
        // A zero upper bound means none. Written as a non-short-circuit test with the zero test bound first: the
        // usual `new.hi != 0 && new.hi < new.lo` gives the same code with the two flag registers of `test` swapped.
        let nz = new.hi != 0;
        if (new.hi < new.lo) & nz {
            return Err(LimitError::UpperBelowLower);
        }
        if let Some(e) = extra.into_option() {
            new.extra = e;
        }
        *v = new;
        Ok(())
    }
}

/// Other users of u64-keyed maps, so that the SipHash helper stays out of line as in node #115. Scaffolding, not claimed.
#[inline(never)]
fn exercise<K: Copy + Eq + std::hash::Hash, V: Default>(m: &mut IndexMap<K, V>, k: &K) {
    black_box(m.get(black_box(k)));
    black_box(m.get_mut(black_box(k)));
    black_box(m.get_index_of(black_box(k)));
    black_box(m.get_full(k));
    black_box(m.insert(*k, V::default()));
    black_box(m.entry(*k).or_default());
    black_box(m.contains_key(k));
    black_box(m.swap_remove(k));
    black_box(m.shift_remove(k));
}

fn main() {
    macro_rules! users {
        ($($payload:ty),*) => { $(exercise(black_box(&mut IndexMap::<u64, $payload>::new()), black_box(&42u64));)* };
    }
    users!(Limits, u64, [u64; 1], [u64; 2], [u64; 4], (String, [u64; 1]), (Vec<u64>, [u64; 1]), (bool, [u64; 3]), [u64; 13]);
    let a: fn(&mut Owner, u64, Update<u64>, Update<u64>, Update<u64>) -> Result<(), LimitError> = Owner::update;
    black_box(a);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn layout_matches_node() {
        assert_eq!(std::mem::size_of::<Limits>(), 0x20);
        assert_eq!(std::mem::offset_of!(Limits, extra), 0);
        assert_eq!(std::mem::offset_of!(Limits, lo), 0x10);
        assert_eq!(std::mem::offset_of!(Limits, hi), 0x18);
        assert_eq!(std::mem::offset_of!(Owner, limits), 0x10);
        assert_eq!(std::mem::size_of::<Update<u64>>(), 16);
        let ok: Result<(), LimitError> = Ok(());
        assert_eq!(std::mem::size_of_val(&ok), 1);
    }

    #[test]
    fn keep_clear_set_and_rejected_bounds() {
        let mut o = Owner::new();
        assert!(o.update(5, Update::Set(10), Update::Set(20), Update::Set(7)).is_ok());
        assert_eq!(o.limits[&5], Limits { extra: Some(7), lo: 10, hi: 20 });
        assert_eq!(o.update(5, Update::Set(30), Update::Keep, Update::Clear), Err(LimitError::UpperBelowLower));
        assert_eq!(o.limits[&5], Limits { extra: Some(7), lo: 10, hi: 20 });
        assert!(o.update(5, Update::Set(30), Update::Clear, Update::Clear).is_ok());
        assert_eq!(o.limits[&5], Limits { extra: None, lo: 30, hi: 0 });
        assert_eq!(o.update(9, Update::Set(2), Update::Set(1), Update::Keep), Err(LimitError::UpperBelowLower));
        assert_eq!(o.limits[&9], Limits::default());
    }
}
