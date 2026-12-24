//! Stand-ins for the types below the profiled lock. Only size, ownership and call
//! shape are modelled; none of these bodies is credited to node #115.
use std::collections::{BTreeMap, VecDeque};
use std::hint::black_box;
use std::sync::atomic::{AtomicUsize, Ordering::*};
use std::sync::Arc;

/// Sorted rows up to 64 entries, a tree above.
#[derive(Clone)]
pub struct L1Map<K, V>(Rows<K, V>);
#[derive(Clone)]
enum Rows<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}
impl<K: Ord, V> FromIterator<(K, V)> for L1Map<K, V> {
    fn from_iter<I: IntoIterator<Item = (K, V)>>(i: I) -> Self {
        let mut r: Vec<(K, V)> = i.into_iter().collect();
        r.sort_by(|a, b| a.0.cmp(&b.0));
        if r.len() <= 64 {
            Self(Rows::Small(r.into()))
        } else {
            Self(Rows::Large(r.into_iter().collect()))
        }
    }
}
/// A member with an out-of-line destructor.
pub struct Part {
    v: u64,
}
impl Drop for Part {
    #[inline(never)]
    fn drop(&mut self) {
        black_box(self.v);
    }
}
impl Part {
    #[inline(never)]
    pub fn new(v: u64) -> Self {
        Part { v: black_box(v) }
    }
}
pub struct Seat {
    a: [u64; 2],
    state: AtomicUsize,
    b: [u64; 3],
}
pub struct Registry {
    live: AtomicUsize,
    sleep: u64,
    seats: Vec<Seat>,
}
impl Registry {
    #[inline(never)]
    fn wake(&self, i: usize) {
        black_box((i, self.sleep));
    }
}
/// Owner of a worker pool. Dropping it asks the workers to stop.
pub struct Pool {
    registry: Arc<Registry>,
}
impl Pool {
    #[inline(never)]
    pub fn new(kind: usize, n: usize, name: &'static str) -> Self {
        black_box((name, kind));
        Pool {
            registry: Arc::new(Registry {
                live: AtomicUsize::new(1),
                sleep: 0,
                seats: (0..n)
                    .map(|_| Seat {
                        a: [0; 2],
                        state: AtomicUsize::new(0),
                        b: [0; 3],
                    })
                    .collect(),
            }),
        }
    }
}
impl Drop for Pool {
    fn drop(&mut self) {
        let r = &*self.registry;
        if r.live.fetch_sub(1, AcqRel) == 1 {
            for (i, s) in r.seats.iter().enumerate() {
                if s.state.swap(3, AcqRel) == 2 {
                    r.wake(i);
                }
            }
        }
    }
}
pub struct Key {
    token: u64,
    file: &'static str,
    line: u32,
}
pub struct LockId {
    key: Key,
    on: bool,
}
impl LockId {
    #[inline(never)]
    #[track_caller]
    pub fn new(name: String) -> Self {
        let l = std::panic::Location::caller();
        black_box(&name);
        Self {
            key: Key {
                file: l.file(),
                line: l.line(),
                token: black_box(1),
            },
            on: black_box(false),
        }
    }
}
impl Drop for LockId {
    #[inline(never)]
    fn drop(&mut self) {
        black_box((self.key.file, self.key.line, self.key.token, self.on));
    }
}
