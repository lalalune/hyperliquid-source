#![forbid(unsafe_code)]
#[allow(dead_code)]
#[path = "../../../src/bridge/src/small_map.rs"]
mod small_map;
use small_map::SmallMap;
use std::collections::BTreeSet;
#[cfg(not(trace))]
use std::hint::black_box;
type Address = [u8; 20];
#[repr(C)]
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub struct Row {
    pub voted: u64,
    pub events: u64,
    pub first_miss: [u32; 3],
    pub reserved: u32,
}
type Stats = SmallMap<Address, Row>;
type Members = BTreeSet<Address>;
#[cfg(not(trace))]
type Tree = std::collections::BTreeMap<Address, Row>;

#[inline(never)]
fn retain_active(stats: &mut Stats, members: &Members) {
    stats.retain(|k, _| members.contains(k));
}

#[cfg(not(trace))]
#[global_allocator]
static ALLOC: support::Jemalloc = support::Jemalloc;

#[cfg(not(trace))]
fn main() {
    black_box(retain_active as fn(&mut Stats, &Members));
    black_box(retain_inactive as fn(&mut Stats, &Members));
    black_box(<Tree as IntoIterator>::into_iter as fn(Tree) -> _);
    black_box(
        <Vec<(Address, Row)> as FromIterator<_>>::from_iter::<
            std::collections::btree_map::IntoIter<Address, Row>,
        > as fn(_) -> _,
    );
}

#[inline(never)]
fn retain_inactive(stats: &mut Stats, members: &Members) {
    stats.retain(|k, _| !members.contains(k));
}

// Synthetic rows encode distinct payloads. A change to any word is observable.
#[cfg(trace)]
fn main() {
    use std::io::{self, BufRead};
    use std::mem::{offset_of, size_of};
    assert_eq!(size_of::<Stats>(), 32);
    assert_eq!(size_of::<(Address, Row)>(), 56);
    assert_eq!(offset_of!((Address, Row), 1), 24);
    assert_eq!(offset_of!(Row, first_miss), 16);
    let address = |k: u8| {
        let mut a = [0x41; 20];
        a[19] = k;
        a
    };
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut parts = line.split_whitespace();
        let form = parts.next().unwrap();
        let n = parts.next().unwrap().parse::<u8>().unwrap();
        let members = parts
            .map(|s| address(s.parse().unwrap()))
            .collect::<Members>();
        let input = (1..=n).map(|k| {
            (
                address(k),
                Row {
                    voted: k.into(),
                    events: u64::MAX - u64::from(k),
                    first_miss: [0x00fd0017, k.into(), u32::from(k) * 31],
                    reserved: 0,
                },
            )
        });
        let original: Stats = match form {
            "tree" => SmallMap::Tree(input.collect()),
            "flat" => SmallMap::Flat(input.collect()),
            _ => panic!(),
        };
        for predicate in [retain_active, retain_inactive] {
            let mut stats = original.clone();
            predicate(&mut stats, &members);
            print!(
                "{}",
                if matches!(stats, SmallMap::Tree(_)) {
                    "tree"
                } else {
                    "flat"
                }
            );
            for (k, r) in stats.iter() {
                assert_eq!(*k, address(k[19]));
                print!(
                    " {}:{}/{}/{}/{}/{}",
                    k[19], r.voted, r.events, r.first_miss[0], r.first_miss[1], r.first_miss[2]
                );
            }
            println!();
        }
    }
}
