//! Spot hold release bookkeeping at #115 0x3c003c0.
//! The existing binary target separately preserves the caller comparison.
use std::collections::{BTreeMap, BTreeSet, VecDeque};

type User = [u8; 20];
type Tokens = BTreeSet<usize>;

#[derive(Debug)]
pub enum Tracker {
    // Kept in ascending user order by touch.
    Small(VecDeque<(User, Tokens)>),
    Large(BTreeMap<User, Tokens>),
}

impl Default for Tracker {
    fn default() -> Self {
        Self::Small(VecDeque::new())
    }
}

impl Tracker {
    /// Mark a user/token pair. Repeated touches do not count as new entries.
    #[inline(never)]
    pub fn touch(&mut self, user: &User, token: usize) {
        // Test the pre-insertion length, even on an occupied lookup.
        if let Self::Large(tree) = self {
            if tree.len() < 32 {
                *self = Self::Small(std::mem::take(tree).into_iter().collect());
            }
        }
        if let Self::Small(rows) = self {
            match rows.binary_search_by_key(user, |(key, _)| *key) {
                Ok(i) => {
                    rows[i].1.insert(token);
                    return;
                }
                Err(i) if rows.len() < 64 => {
                    rows.insert(i, (*user, Tokens::new()));
                    rows[i].1.insert(token);
                    return;
                }
                Err(_) => *self = Self::Large(std::mem::take(rows).into_iter().collect()),
            }
        }
        if let Self::Large(tree) = self {
            tree.entry(*user).or_default().insert(token);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(i: u8) -> User {
        let mut user = [0; 20];
        user[19] = i;
        user
    }

    #[test]
    fn occupied_at_capacity_and_first_miss() {
        let mut tracker = Tracker::default();
        for i in (1..=64).rev() {
            tracker.touch(&key(i), i.into());
        }
        for token in [usize::MAX, 0, 32, usize::MAX] {
            tracker.touch(&key(32), token);
        }
        let Tracker::Small(rows) = &tracker else {
            panic!()
        };
        assert_eq!(rows.len(), 64);
        assert_eq!(rows[31], (key(32), Tokens::from([0, 32, usize::MAX])));
        tracker.touch(&key(0), 32);
        let Tracker::Large(tree) = &tracker else {
            panic!()
        };
        assert_eq!(tree.len(), 65);
        assert_eq!(tree[&key(0)], Tokens::from([32]));
        assert_eq!(tree[&key(32)], Tokens::from([0, 32, usize::MAX]));
        for i in 1..=64 {
            assert!(tree[&key(i)].contains(&i.into()));
        }
    }

    #[test]
    fn pre_lookup_thresholds() {
        for large in [false, true] {
            for n in [31, 32, 63, 64] {
                for hit in [false, true] {
                    let entries = (1..=n).map(|i| (key(i), Tokens::from([9])));
                    let mut tracker = if large {
                        Tracker::Large(entries.collect())
                    } else {
                        Tracker::Small(entries.collect())
                    };
                    let user = key(u8::from(hit));
                    tracker.touch(&user, 7);
                    let (after, count, tokens) = match &tracker {
                        Tracker::Large(t) => (true, t.len(), &t[&user]),
                        Tracker::Small(q) => (false, q.len(), &q[0].1),
                    };
                    assert_eq!(count, n as usize + usize::from(!hit));
                    assert_eq!(
                        tokens,
                        &if hit {
                            Tokens::from([7, 9])
                        } else {
                            Tokens::from([7])
                        }
                    );
                    assert_eq!(after, if large { n >= 32 } else { n == 64 && !hit });
                    println!(
                        "transition {} {n} {} {}",
                        large as u8, hit as u8, after as u8
                    );
                }
            }
        }
    }
}
