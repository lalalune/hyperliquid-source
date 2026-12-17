#![forbid(unsafe_code)]
use std::collections::{BTreeMap, VecDeque};
use support::{Action, Ch, L1Error, Vault};
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
type Key = [u8; 20];
pub enum Map {
    Small(VecDeque<(Key, Vault)>),
    Large(BTreeMap<Key, Vault>),
}
#[repr(C)]
pub struct State<const GAP: usize> {
    p: [u8; 0x80],
    a: u64,
    mid: [u8; 0x670 - 0x88],
    b: u64,
    pad: [u8; GAP],
    chs: Vec<Ch>,
    gap: [u8; 0xa18 - 0x7d8],
    map: Map,
}
#[inline(never)]
fn locate(ring: &VecDeque<(Key, Vault)>, key: &Key) -> Result<usize, usize> {
    ring.binary_search_by(|(k, _)| k.cmp(key))
}
impl Map {
    fn lookup(&mut self, key: &Key) -> Option<&mut Vault> {
        match self {
            Map::Small(ring) => locate(ring, key)
                .ok()
                .and_then(|i| ring.get_mut(i))
                .map(|(_, v)| v),
            Map::Large(tree) => tree.get_mut(key),
        }
    }
}

include!("clearinghouses.rs");

type Short = State<{ 0x7c0 - 0x678 }>;
type Long = State<{ 0x1330 - 0x678 }>;

fn main() {
    std::hint::black_box(vault_short as fn(&mut Short, Action) -> Result<(), L1Error>);
    std::hint::black_box(vault_long as fn(&mut Long, Action) -> Result<(), L1Error>);
}

#[inline(never)]
pub fn vault_short(st: &mut Short, a: Action) -> Result<(), L1Error> {
    dispatch(st, a)
}

#[inline(never)]
pub fn vault_long(st: &mut Long, a: Action) -> Result<(), L1Error> {
    dispatch(st, a)
}

#[inline(always)]
fn dispatch<const GAP: usize>(st: &mut State<GAP>, a: Action) -> Result<(), L1Error> {
    let entry = st.map.lookup(&a.key);
    if entry.is_none() {
        return Err(L1Error::Missing(a.key));
    }
    let vault = entry.unwrap();
    support::modify(vault, a, (first_house(&st.chs), &st.a, &st.b))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn action(key: Key) -> Action {
        Action {
            prefix: [0; 4],
            first: Some("left".into()),
            second: Some("right".into()),
            key,
            tail: [0; 4],
        }
    }

    fn state<const GAP: usize>(tree: bool) -> State<GAP> {
        let entries = (1..=4).map(|i| ([i; 20], Vault([i as u64; 23])));
        let map = if tree {
            Map::Large(entries.collect())
        } else {
            // Advance the head, keeping four sorted rows across the wrap.
            let mut rows = VecDeque::with_capacity(4);
            rows.push_back(([0; 20], Vault([0; 23])));
            rows.extend(entries.take(3));
            rows.pop_front();
            rows.push_back(([4; 20], Vault([4; 23])));
            assert!(!rows.as_slices().1.is_empty());
            Map::Small(rows)
        };
        State {
            p: [0; 0x80],
            a: 0,
            mid: [0; 0x670 - 0x88],
            b: 0,
            pad: [0; GAP],
            chs: Vec::new(),
            gap: [0; 0xa18 - 0x7d8],
            map,
        }
    }

    #[test]
    fn layout() {
        use std::mem::{offset_of, size_of};
        assert_eq!(offset_of!(Short, map), 0xa18);
        assert_eq!(offset_of!(Short, chs), 0x7c0);
        assert_eq!(offset_of!(Long, chs), 0x1330);
        assert_eq!(offset_of!(Long, map), 0x1588);
        assert_eq!(size_of::<Vault>(), 0xb8);
        assert_eq!(size_of::<(Key, Vault)>(), 0xd0);
        assert_eq!(size_of::<Action>(), 0x68);
        assert_eq!(offset_of!(Action, key), 0x50);
        assert_eq!(offset_of!(Action, first), 0x20);
        assert_eq!(offset_of!(Action, second), 0x38);
    }

    #[test]
    fn miss_precedes_first_house_access() {
        for tree in [false, true] {
            let mut st: Short = state(tree);
            let mut key = [2; 20];
            key[19] = 3;
            assert!(
                matches!(vault_short(&mut st, action(key)), Err(L1Error::Missing(k)) if k == key)
            );
            for i in 1..=4 {
                assert_eq!(st.map.lookup(&[i; 20]).unwrap().0[0], i as u64);
            }
            st.chs.push(Ch([0; 162]));
            vault_short(&mut st, action([4; 20])).unwrap();
        }
    }

    #[test]
    fn long_layout_extreme_keys() {
        for tree in [false, true] {
            let mut st: Long = state(tree);
            for k in [0, 5, 255] {
                assert!(
                    matches!(vault_long(&mut st, action([k;20])), Err(L1Error::Missing(key)) if key == [k;20])
                );
            }
            st.chs.push(Ch([0; 162]));
            for k in 1..=4 {
                vault_long(&mut st, action([k; 20])).unwrap();
            }
        }
    }

    #[test]
    #[should_panic(expected = "UnknownPdi")]
    fn long_hit_requires_first_house() {
        let _ = vault_long(&mut state(false), action([4; 20]));
    }

    #[test]
    #[should_panic(expected = "UnknownPdi")]
    fn hit_requires_first_house() {
        let _ = vault_short(&mut state(true), action([1; 20]));
    }
}
