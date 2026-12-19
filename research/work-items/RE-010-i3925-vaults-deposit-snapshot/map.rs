// SPDX-License-Identifier: MIT
#![forbid(unsafe_code)]
use base::Iter;
use std::collections::{BTreeMap, VecDeque};
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
type Account = [u8; 20];
#[repr(C)]
pub struct State {
    share: f64,
    rest: [u64; 2],
    first: [u32; 3],
    marker: std::num::NonZeroU32,
    tail: [u32; 2],
}
pub enum Amounts {
    Ring(VecDeque<(Account, f64)>),
    Tree(BTreeMap<Account, f64>),
}
impl FromIterator<(Account, f64)> for Amounts {
    #[inline(never)]
    fn from_iter<I: IntoIterator<Item = (Account, f64)>>(rows: I) -> Self {
        let mut v: Vec<_> = rows.into_iter().collect();
        v.sort_by(|a, b| a.0.cmp(&b.0));
        v.dedup_by(|a, b| {
            if a.0 == b.0 {
                std::mem::swap(a, b);
                true
            } else {
                false
            }
        });
        Self::sorted(v)
    }
}
impl Amounts {
    #[inline(always)]
    fn sorted(v: Vec<(Account, f64)>) -> Self {
        if v.len() > 64 {
            Self::Tree(v.into_iter().collect())
        } else {
            let mut q = VecDeque::from(v);
            q.shrink_to_fit();
            Self::Ring(q)
        }
    }
}
pub fn amounts(rows: Iter<'_, Account, State>, equity: f64) -> Amounts {
    rows.map(|(key, state)| (*key, state.share * equity))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn duplicate_runs_and_cutovers() {
        for n in [0u8, 1, 2, 19, 20, 21, 22, 63, 64, 65, 127] {
            let mut rows = Vec::new();
            for k in (0..n).rev() {
                let mut key = [3; 20];
                key[19] = k;
                rows.push((key, -1.0));
                rows.push((key, -2.0));
                rows.push((key, f64::from(k)));
            }
            let out: Amounts = rows.into_iter().collect();
            let actual: Vec<_> = match out {
                Amounts::Ring(q) => {
                    assert!(n <= 64);
                    q.into()
                }
                Amounts::Tree(t) => {
                    assert!(n > 64);
                    t.into_iter().collect()
                }
            };
            assert_eq!(actual.len(), usize::from(n));
            for (i, (k, v)) in actual.iter().enumerate() {
                assert_eq!((usize::from(k[19]), *v), (i, i as f64));
            }
        }
    }

    #[test]
    fn follower_values() {
        for n in [0u8, 1, 20, 21, 64, 65] {
            let values: VecDeque<_> = (0..n)
                .map(|k| {
                    (
                        [k; 20],
                        State {
                            share: f64::from(k) * 0.25,
                            rest: [0; 2],
                            first: [0; 3],
                            marker: 1.try_into().unwrap(),
                            tail: [0; 2],
                        },
                    )
                })
                .collect();
            let mapped = amounts(Iter::Small(values.iter()), -2.);
            let rows: Vec<_> = match mapped {
                Amounts::Ring(q) => q.into(),
                Amounts::Tree(t) => t.into_iter().collect(),
            };
            assert_eq!(rows.len(), n as usize);
            for (i, (key, v)) in rows.iter().enumerate() {
                assert_eq!(*key, [i as u8; 20]);
                assert_eq!(v.to_bits(), (i as f64 * -0.5).to_bits());
            }
        }
    }
}
