// SPDX-License-Identifier: MIT
fn main() {
    use std::collections::{BTreeMap, VecDeque};
    assert_eq!(std::mem::size_of::<(Address, Retired)>(), 56);
    assert_eq!(std::mem::offset_of!(Retired, stamp), 0);
    assert_eq!(std::mem::size_of::<L1MapIter<Address, Retired>>(), 72);
    let mut cases = 0;
    let mut wraps = 0;
    for n in [0usize, 1, 3, 4, 5, 11, 12, 64, 193] {
        for seed in 0..5 {
            let mut q = VecDeque::with_capacity(n + 1);
            let dummy = (
                [0; 20],
                Retired {
                    stamp: 0,
                    owner: [0; 20],
                },
            );
            for _ in 0..(n / 2 + 1) {
                q.push_back(dummy);
            }
            q.drain(..n / 2);
            for i in 0..n {
                let mut key = [0x42; 20];
                key[19] = i as u8;
                q.push_back((
                    key,
                    Retired {
                        stamp: [0, 1, 2, u64::MAX - 1, u64::MAX][(seed + i) % 5],
                        owner: [0xff; 20],
                    },
                ));
            }
            q.pop_front();
            if !q.as_slices().1.is_empty() {
                wraps += 1;
            }
            let tree: BTreeMap<_, _> = q.iter().copied().rev().collect();
            for now in [0, 1, 2, 3, u64::MAX - 1, u64::MAX] {
                let mut want = Vec::new();
                for (k, v) in &q {
                    if v.stamp < now {
                        want.push(*k);
                    }
                }
                for iter in [L1MapIter::Small(q.iter()), L1MapIter::Large(tree.iter())] {
                    let got = expired(iter, &now);
                    assert_eq!(got, want);
                    assert_eq!(
                        got.capacity(),
                        match got.len() {
                            0 => 0,
                            n => n.next_power_of_two().max(4),
                        }
                    );
                    cases += 1;
                }
            }
        }
    }
    println!("{cases} expiry cases, {wraps} wrapped rings");
}
