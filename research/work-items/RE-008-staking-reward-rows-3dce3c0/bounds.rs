// SPDX-License-Identifier: MIT
// Test-only sink. No target runtime or foreign allocator is linked here.
use std::sync::atomic::{AtomicUsize, Ordering};
static EVENTS: AtomicUsize = AtomicUsize::new(0);

#[unsafe(no_mangle)]
pub fn report(severity: u8, _: &CodeLine) {
    assert_eq!(severity, 0);
    EVENTS.fetch_add(1, Ordering::Relaxed);
}

fn rows<V>(mut pairs: Vec<(Address, V)>, tree: bool) -> L1Map<Address, V> {
    if tree {
        L1Map::Large(pairs.into_iter().collect())
    } else {
        let mut ring = VecDeque::with_capacity(pairs.len());
        let tail = pairs.split_off(pairs.len() / 2);
        ring.extend(tail);
        for item in pairs.into_iter().rev() {
            ring.push_front(item);
        }
        L1Map::Small(ring)
    }
}

fn addr(i: usize) -> Address {
    let mut bytes = [0x53; 20];
    bytes[19] = i as u8;
    Address(bytes)
}

pub fn bounds() {
    assert_eq!(size_of::<(Address, Option<Wei>)>(), 40);
    let mut cases = 0;
    for len in [0, 1, 2, 3, 4, 5, 19, 20, 21, 63, 64, 65, 80] {
        for tree in [false, true] {
            for rate in [-1.0, 0.0, 0.5, 1.0, 1.01, 1.01001, f64::NAN] {
                for reserve in [None, Some(0), Some(3), Some(50000)] {
                    let stakes = rows(
                        (0..len)
                            .map(|i| {
                                (
                                    addr(i),
                                    Stake {
                                        wei: Wei((100 + i) as u64),
                                        other: Wei(9),
                                    },
                                )
                            })
                            .collect(),
                        tree,
                    );
                    let mut state = Staking {
                        a: [0; 26],
                        b: [0; 18],
                        c: [0; 9],
                        profiles: rows(
                            (0..len)
                                .filter(|i| i % 5 != 1)
                                .map(|i| {
                                    (
                                        addr(i),
                                        Profile {
                                            name: String::new(),
                                            description: String::new(),
                                            commission: 0,
                                            ip: [0; 4],
                                            signer: addr(i + 100),
                                            tail: [0; 8],
                                        },
                                    )
                                })
                                .collect(),
                            tree,
                        ),
                        jailed: (0..len)
                            .filter(|i| i % 5 == 3)
                            .map(|i| addr(i + 100))
                            .collect(),
                        reserve: reserve.map(Wei),
                        staged: rows(vec![], tree),
                    };
                    let active = rows(
                        (0..len)
                            .filter(|i| i % 5 != 2)
                            .map(|i| (addr(i + 100), 1))
                            .collect(),
                        tree,
                    );
                    EVENTS.store(0, Ordering::Relaxed);
                    let output = state.run(&stakes, &active, rate);
                    assert_eq!(matches!(output, L1Map::Large(_)), len > 64);
                    let mut iter = output.iter();
                    let mut left = reserve;
                    let mut reports = 0;
                    for i in 0..len {
                        let eligible = matches!(i % 5, 0 | 4);
                        let amount = if rate == 1.0 || rate == 1.01 {
                            (100 + i) as u64 + u64::from(rate == 1.01)
                        } else if rate == 0.5 {
                            ((100 + i) / 2) as u64
                        } else {
                            0
                        };
                        let (a, v) = iter.next().unwrap();
                        assert!(*a == addr(i));
                        assert_eq!(v.map(|w| w.0), eligible.then_some(amount));
                        let mut debit = None;
                        if let Some(ref mut balance) = left {
                            if eligible && amount > 0 {
                                reports += usize::from(amount > *balance);
                                let taken = amount.min(*balance);
                                *balance -= taken;
                                debit = Some(taken);
                            }
                        }
                        assert_eq!(state.staged.get(a).map(|v| v.0), debit);
                    }
                    assert!(iter.next().is_none());
                    assert_eq!(left, state.reserve.map(|v| v.0));
                    assert_eq!(reports, EVENTS.load(Ordering::Relaxed));
                    cases += 1;
                }
            }
        }
    }
    println!("{cases} reward cases");
}
