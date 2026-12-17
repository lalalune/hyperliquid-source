use node115_slice20_equal::{queue::*, tag95_order::Ordered, tracker::*};
fn put(m: &mut [u8], a: usize, v: usize) {
    m[a..a + 8].copy_from_slice(&v.to_le_bytes())
}
fn query() -> QueueKey {
    QueueKey::retained(Ordered::Slot3)
}
struct Probe {
    checks: usize,
    trace: Vec<u8>,
}
impl IdentifierOps for Probe {
    fn check(&mut self, pair: &[u8; 64]) -> bool {
        self.trace.extend([1, pair[0], pair[32]]);
        let b = self.checks & 1 != 0;
        self.checks >>= 1;
        b
    }
    fn short(&mut self, h: &mut [u8; 32], k: [u8; 20]) {
        self.trace.push(2);
        self.trace.extend(k);
        h[0] = 201;
    }
    fn long(&mut self, h: &mut [u8; 32], k: [u8; 32]) {
        self.trace.push(3);
        self.trace.extend(k);
        h[0] = 202;
    }
}
fn main() {
    let q = query();
    for tree in [false, true] {
        for slot in 0..11 {
            for tag in [95, 134, 134 + (1usize << 32)] {
                for short in [false, true] {
                    for checks in 0..4 {
                        let mut m = vec![0; 6000];
                        let mut rows = Rows::with_capacity(11);
                        for (a, v) in [
                            (24, 1),
                            (32, 64),
                            (48, 1),
                            (64, tag),
                            (304, if tree { 1 << 63 } else { 11 }),
                            (312, 1024),
                            (320, if tree { 0 } else { 7 }),
                            (328, 11),
                        ] {
                            put(&mut m, a, v)
                        }
                        for _ in 0..7 {
                            rows.push_back(QueueRow::other(94, [0; 64]).unwrap());
                        }
                        for j in 0..11 {
                            let value = [10 + j as u8; 64];
                            let t = if j < slot {
                                94
                            } else if j == slot {
                                95
                            } else {
                                96
                            };
                            if tree {
                                m[1024 + j * 64..1088 + j * 64].copy_from_slice(&value);
                                put(&mut m, 1024 + 704 + j * 240, t);
                            } else {
                                if j < 7 {
                                    rows.pop_front();
                                }
                                rows.push_back(if j == slot {
                                    QueueRow::new(query(), value)
                                } else {
                                    QueueRow::other(t as u64, value).unwrap()
                                });
                            }
                        }
                        if tree {
                            put(&mut m, 1024 + 0xd1a, 11)
                        } else {
                            assert_eq!(rows.as_slices().0.len(), 4);
                        }
                        let id = if short {
                            Identifier::Short(core::array::from_fn(|i| 31 + i as u8))
                        } else {
                            Identifier::Long(core::array::from_fn(|i| 31 + i as u8))
                        };
                        let mut probe = Probe {
                            checks,
                            trace: vec![],
                        };
                        let b = update_retained(
                            &mut m,
                            &q,
                            |a| (a == 1024 + 704 + slot * 240).then_some(q.payload()),
                            Some(&mut rows),
                            id,
                            &mut probe,
                        )
                        .unwrap()
                        .unwrap();
                        for j in 0..11 {
                            let v = if tree {
                                &m[1024 + j * 64..1088 + j * 64]
                            } else {
                                &rows[j].value[..]
                            };
                            if j == slot {
                                probe.trace.extend(v)
                            } else {
                                assert_eq!(v, [10 + j as u8; 64])
                            }
                        }
                        probe.trace.push(b as u8);
                        for x in probe.trace {
                            print!("{x:02x}")
                        }
                        println!();
                    }
                }
            }
        }
    }
    let mut probe = Probe {
        checks: 3,
        trace: vec![],
    };
    let mut m = [0; 512];
    for (a, v) in [(24, 1), (32, 64), (48, 1)] {
        put(&mut m, a, v)
    }
    assert_eq!(
        update_retained(
            &mut m,
            &q,
            |_| None,
            Some(&mut Rows::new()),
            Identifier::Long([0; 32]),
            &mut probe
        ),
        Ok(None)
    );
    assert!(probe.trace.is_empty());
}
