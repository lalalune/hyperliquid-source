use chrono::TimeDelta;
use std::collections::{btree_map, vec_deque, BTreeMap, VecDeque};
use std::sync::atomic::{AtomicUsize, Ordering};

pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Tree(BTreeMap<K, V>),
}
pub enum Rows<K, V> {
    Tree(btree_map::IntoIter<K, V>),
    Small(vec_deque::IntoIter<(K, V)>),
}
impl<K, V> Iterator for Rows<K, V> {
    type Item = (K, V);
    fn next(&mut self) -> Option<(K, V)> {
        match self {
            Self::Tree(t) => t.next(),
            Self::Small(d) => d.next(),
        }
    }
}
impl<K, V> IntoIterator for L1Map<K, V> {
    type Item = (K, V);
    type IntoIter = Rows<K, V>;
    fn into_iter(self) -> Rows<K, V> {
        match self {
            Self::Small(d) => Rows::Small(d.into_iter()),
            Self::Tree(t) => Rows::Tree(t.into_iter()),
        }
    }
}
impl<K: Ord, V> L1Map<K, V> {
    fn search(d: &VecDeque<(K, V)>, k: &K) -> Result<usize, usize> {
        d.binary_search_by(|(x, _)| x.cmp(k))
    }
    pub fn get(&self, k: &K) -> Option<&V> {
        match self {
            Self::Tree(t) => t.get(k),
            Self::Small(d) => Self::search(d, k).ok().and_then(|j| d.get(j)).map(|r| &r.1),
        }
    }
    /// The lookup of the settings map stays a separate function in the target.
    #[inline(never)]
    pub fn find(&self, k: &K) -> Option<&V> {
        self.get(k)
    }
    pub fn contains_key(&self, k: &K) -> bool {
        match self {
            Self::Tree(t) => t.contains_key(k),
            Self::Small(d) => Self::search(d, k).is_ok(),
        }
    }
    #[inline(never)]
    pub fn remove(&mut self, k: &K) -> Option<V> {
        match self {
            Self::Tree(t) => t.remove(k),
            Self::Small(d) => Self::search(d, k)
                .ok()
                .and_then(|j| d.remove(j))
                .map(|r| r.1),
        }
    }
    #[inline(never)]
    pub fn entry(&mut self, k: K) -> Entry<'_, K, V> {
        match self {
            Self::Tree(t) => match t.entry(k) {
                btree_map::Entry::Vacant(e) => Entry::Vacant(Vacant::Large(e)),
                btree_map::Entry::Occupied(e) => Entry::Occupied(Occupied::Large(e)),
            },
            Self::Small(d) => match Self::search(d, &k) {
                Ok(idx) => Entry::Occupied(Occupied::Small { map: d, idx }),
                Err(idx) => Entry::Vacant(Vacant::Small {
                    map: d,
                    idx,
                    key: k,
                }),
            },
        }
    }
}
pub enum Entry<'a, K, V> {
    Vacant(Vacant<'a, K, V>),
    Occupied(Occupied<'a, K, V>),
}
pub enum Vacant<'a, K, V> {
    Small {
        map: &'a mut VecDeque<(K, V)>,
        idx: usize,
        key: K,
    },
    Large(btree_map::VacantEntry<'a, K, V>),
}
pub enum Occupied<'a, K, V> {
    Small {
        map: &'a mut VecDeque<(K, V)>,
        idx: usize,
    },
    Large(btree_map::OccupiedEntry<'a, K, V>),
}
impl<'a, K: Ord, V> Occupied<'a, K, V> {
    #[inline(always)]
    fn into_mut(self) -> &'a mut V {
        match self {
            Self::Small { map, idx } => &mut map.get_mut(idx).expect("Out of bounds access").1,
            Self::Large(e) => e.into_mut(),
        }
    }
}
impl<'a, K: Ord, V> Entry<'a, K, V> {
    #[inline(never)]
    pub fn or_default(self) -> &'a mut V
    where
        V: Default,
    {
        match self {
            Self::Occupied(e) => e.into_mut(),
            Self::Vacant(Vacant::Small { map, idx, key }) => {
                map.insert(idx, (key, V::default()));
                Occupied::Small { map, idx }.into_mut()
            }
            Self::Vacant(Vacant::Large(e)) => {
                Occupied::Large(e.insert_entry(V::default())).into_mut()
            }
        }
    }
}
/// Non-negative seconds of a difference; zero when not finite.
pub fn seconds(d: TimeDelta) -> f64 {
    let (secs, nanos) = (d.num_seconds(), d.subsec_nanos());
    let x = (secs as f64 + nanos as f64 / 1e9).max(0.0);
    if x.is_finite() {
        x
    } else {
        0.0
    }
}
pub fn units(x: f64) -> u64 {
    let x = x.round().max(0.0);
    let x = if !x.is_finite() {
        0.0
    } else if x > u64::MAX as f64 {
        u64::MAX as f64
    } else {
        x
    };
    x as u64
}
#[inline(never)]
#[track_caller]
pub fn alert(code: u8) {
    ALERTS.fetch_add(1, Ordering::Relaxed);
    eprintln!("{code} {}", std::panic::Location::caller());
}
/// Alerts so far; a stand-in for the target's event routing.
pub static ALERTS: AtomicUsize = AtomicUsize::new(0);
pub fn since(now: &chrono::NaiveDateTime, then: &chrono::NaiveDateTime) -> f64 {
    seconds(now.signed_duration_since(*then))
}
