// SPDX-License-Identifier: MIT
// RE-009 #3923. ELF comparison only. The verifier supplies allocator, error
// layout and limited writer. External Rust calls model unresolved boundaries.
use std::collections::{BTreeMap, VecDeque};
enum History {
    Ring(VecDeque<(u64, u64)>),
    Tree(BTreeMap<u64, u64>),
}
#[repr(C)]
struct State {
    prefix: [u64; 5],
    height: u64,
    right: [u64; 10],
    epoch: Option<u64>,
    mid: [u64; 160],
    history: History,
    after: [u8; 0xb9a - 0x5b0],
    mode: u8,
    tail: [u8; 0xd88 - 0xb9b],
    staking: [u64; 1],
}
unsafe extern "Rust" {
    safe fn stage(
        staking: &[u64; 1],
        mode: u8,
        state: &State,
        selected: Option<u64>,
    ) -> (Option<Map<[u64; 2]>>, Option<Map<u64>>);
    safe fn producer(owner: &mut State) -> Round;
    safe fn init_label() -> String;
    safe fn init_args() -> String;
    safe fn destroy(r: &mut Round);
}
#[inline(never)]
pub fn find(q: &VecDeque<(u64, u64)>, key: &u64) -> Result<usize, usize> {
    q.binary_search_by_key(key, |row| row.0)
}
#[unsafe(no_mangle)]
fn step(owner: &mut &mut State, flag: bool) -> Round {
    let owner = &mut **owner;
    let mode = owner.mode;
    let value = if let Some(key) = owner.epoch {
        match &owner.history {
            History::Tree(tree) => tree.get(&key),
            History::Ring(q) => find(q, &key).ok().and_then(|i| q.get(i)).map(|row| &row.1),
        }
        .copied()
    } else {
        None
    };
    let (first, second) = stage(&owner.staking, mode, owner, value);
    if let Some(m) = first {
        for (&k, v) in m.iter() {
            if v[0] != 0 {
                if let Ok(a) = lookup(&owner.staking, k) {
                    debit(owner, &a, 1);
                }
            }
        }
    }
    if let Some(other) = second {
        drop(other);
    }
    let result = produce(owner);
    let h = owner.height;
    if h % 100 == 0 {
        if flag {
            print!(
                "{} WARN >>> {} @@ {}\n\n",
                chrono::Utc::now()
                    .naive_utc()
                    .format("%Y-%m-%dT%H:%M:%S%.3fZ"),
                LABEL.as_str(),
                limited::LimitedDisplay(format_args!("applied block {}", h))
            );
        }
        LazyLock::force(&ARGS);
    }
    result
}
const _: () = assert!(std::mem::offset_of!(State, history) == 0x590);

type Addr = [u8; 20];
enum Map<V> {
    Ring(VecDeque<(Addr, V)>),
    Tree(BTreeMap<Addr, V>),
}
enum Iter<'a, V> {
    Ring(std::collections::vec_deque::Iter<'a, (Addr, V)>),
    Tree(std::collections::btree_map::Iter<'a, Addr, V>),
}
impl<'a, V> Iterator for Iter<'a, V> {
    type Item = (&'a Addr, &'a V);
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Ring(q) => q.next().map(|(k, v)| (k, v)),
            Self::Tree(t) => t.next(),
        }
    }
}
impl<V> Map<V> {
    fn iter(&self) -> Iter<'_, V> {
        match self {
            Self::Ring(q) => Iter::Ring(q.iter()),
            Self::Tree(t) => Iter::Tree(t.iter()),
        }
    }
}
unsafe extern "Rust" {
    safe fn lookup(registry: &[u64; 1], k: Addr) -> Result<Addr, Error>;
    safe fn external_debit(state: &mut State, user: &Addr, n: u64);
}
#[inline(never)]
pub fn debit(state: &mut State, user: &Addr, n: u64) {
    external_debit(state, user, n)
}
#[unsafe(no_mangle)]
pub fn entries() {
    std::hint::black_box(find as *const ());
    std::hint::black_box(debit as *const ());
    std::hint::black_box(
        std::collections::btree_map::Iter::<'_, Addr, [u64; 2]>::next as *const (),
    );
    std::hint::black_box(std::collections::btree_map::IntoIter::<Addr, u64>::next as *const ());
}

use std::sync::LazyLock;
static LABEL: LazyLock<String> = LazyLock::new(|| init_label());
static ARGS: LazyLock<String> = LazyLock::new(|| init_args());
struct Round([u64; 9]);
impl Drop for Round {
    #[inline(never)]
    fn drop(&mut self) {
        destroy(self)
    }
}
#[inline(never)]
fn produce(owner: &mut State) -> Round {
    producer(owner)
}

const _: () = {
    assert!(std::mem::offset_of!(State, height) == 0x28);
    assert!(std::mem::size_of::<Round>() == 72);
    assert!(std::mem::size_of::<Result<Addr, Error>>() == 112);
    assert!(std::mem::size_of::<Option<Map<u64>>>() == 32);
    assert!(std::mem::size_of::<Option<Map<[u64; 2]>>>() == 32);
};
