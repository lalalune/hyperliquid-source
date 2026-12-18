// MIT. #115 LinkStakingUser request. Only observed layout constraints are modelled.
use std::collections::{BTreeMap, VecDeque};
#[cfg(not(test))]
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
type Key = [u8; 20];
type Row = [u64; 3];
pub enum Map {
    Ring(VecDeque<(Key, Row)>),
    Tree(BTreeMap<Key, Row>),
}
#[repr(u16)]
pub enum Error {
    Other = 0,
    Missing(String) = 0x16f,
    Large([u128; 6]) = 417,
}
type Pair = (Key, Key);
type Reply = Result<(), Error>;
#[repr(C)]
pub struct State<const N: usize> {
    prefix: [u8; N],
    accounts: Map,
    gap: [u8; 0x30d0],
    links: u64,
}
#[cfg(not(test))]
extern "Rust" {
    fn request(links: &mut u64, pair: Pair) -> Reply;
}
mod compact {
    use super::*;
    #[inline(never)]
    pub fn locate(ring: &VecDeque<(Key, Row)>, key: &Key) -> Result<usize, usize> {
        ring.binary_search_by_key(key, |r| r.0)
    }
}
use compact::locate;
#[inline(always)]
fn check<const N: usize>(state: &mut State<N>, pair: Pair) -> Reply {
    let key = pair.0;
    let present = exists(&state.accounts, key);
    if !present {
        return Err(Error::Missing("Staking user has no staked HYPE".to_owned()));
    }
    unsafe { request(&mut state.links, pair) }
}
mod lookup {
    use super::*;
    #[inline]
    pub fn exists(map: &Map, key: Key) -> bool {
        match map {
            Map::Ring(rows) => locate(rows, &key).is_ok(),
            Map::Tree(rows) => rows.contains_key(&key),
        }
    }
}
use lookup::exists;
#[no_mangle]
pub fn central(state: &mut State<0xfb0>, pair: Pair) -> Reply {
    check(state, pair)
}

#[no_mangle]
pub fn recording(state: &mut State<0x1b20>, pair: Pair) -> Reply {
    check(state, pair)
}
#[cfg(not(test))]
fn main() {
    std::hint::black_box(recording as *const ());
    std::hint::black_box(central as *const ());
}

// Synthetic request boundary. It should see both keys, in order, only on a hit.
#[cfg(test)]
unsafe fn request(links: &mut u64, pair: Pair) -> Reply {
    assert_eq!(pair.1, [0x81; 20]);
    *links += 1;
    if pair.0 == [0x82; 20] {
        Err(Error::Other)
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    type Base = State<0xfb0>;
    type Extended = State<0x1b20>;
    const SECOND: Key = [0x81; 20];
    #[test]
    fn layout() {
        use std::mem::{offset_of, size_of};
        assert_eq!(offset_of!(Base, accounts), 0xfb0);
        assert_eq!(offset_of!(Base, links), 0x40a0);
        assert_eq!(offset_of!(Extended, accounts), 0x1b20);
        assert_eq!(offset_of!(Extended, links), 0x4c10);
        assert_eq!(size_of::<Reply>(), 112);
        assert_eq!(size_of::<(Key, Row)>(), 48);
        assert_eq!(size_of::<Pair>(), 40);
    }
    fn exercise<const N: usize>(map: Map, entry: fn(&mut State<N>, Pair) -> Reply, keys: &[Key]) {
        let mut state = State {
            prefix: [0; N],
            accounts: map,
            gap: [0; 0x30d0],
            links: 0,
        };
        for first in (0..=255).map(|n| [n; 20]).chain([[0; 20], [255; 20]]) {
            let before = state.links;
            let result = entry(&mut state, (first, SECOND));
            if keys.contains(&first) {
                assert_eq!(state.links, before + 1);
                if first == [0x82; 20] {
                    assert!(matches!(result, Err(Error::Other)));
                } else {
                    assert!(result.is_ok());
                }
            } else {
                assert_eq!(before, state.links);
                assert!(
                    matches!(result,Err(Error::Missing(s)) if s=="Staking user has no staked HYPE")
                );
            }
        }
    }
    fn cases(keys: &[Key]) {
        let entries = keys.iter().copied().map(|key| (key, [0; 3]));
        for tree in [false, true] {
            let build = || {
                if tree {
                    Map::Tree(entries.clone().collect())
                } else {
                    Map::Ring(entries.clone().collect())
                }
            };
            exercise(build(), central, keys);
            exercise(build(), recording, keys);
        }
    }
    #[test]
    fn first_key_and_empty_root() {
        cases(&[]);
        cases(&[SECOND]);
        cases(&[[0x82; 20]]);
    }
    #[test]
    fn both_paths_and_zero_rows() {
        let keys: Vec<Key> = (0..=254).step_by(2).map(|n| [n; 20]).collect();
        for n in [1, 11, 12, 31, 32, 63, 64, 65, 128] {
            cases(&keys[..n]);
        }
    }
    #[test]
    fn wrapped_ring_and_last_byte() {
        let mut ring = VecDeque::with_capacity(8);
        for _ in 0..6 {
            ring.push_back(([0; 20], [0; 3]));
        }
        for _ in 0..5 {
            ring.pop_front();
        }
        for n in 1..8 {
            let mut k = [0; 20];
            k[19] = n * 2;
            ring.push_back((k, [0; 3]));
        }
        assert!(!ring.as_slices().1.is_empty());
        let tree = Map::Tree(ring.iter().copied().collect());
        for map in [Map::Ring(ring), tree] {
            for n in 0..=255 {
                let mut key = [0; 20];
                key[19] = n;
                assert_eq!(exists(&map, key), n <= 14 && n % 2 == 0);
            }
        }
    }
}
