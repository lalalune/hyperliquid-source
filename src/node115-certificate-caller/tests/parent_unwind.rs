use node115_certificate_caller::{OwnerEvent, Release, RetainedRow};
use std::panic::{AssertUnwindSafe, catch_unwind};

#[test]
fn interrupted_tree_resumes_after_all_later_fields() {
    use Release::*;
    const TREE: u64 = 1 << 63;
    // Each parent may be simple, composite without QC, or composite with QC.
    // Proof may also be absent. Exercise vector and tree cleanup continuations.
    let mut cases = 0;
    for first in 0..3 {
        for second in 0..4 {
            for mask in 0..128 {
                let mut image = [0; 872];
                let mut put =
                    |at: usize, n: u64| image[at..at + 8].copy_from_slice(&n.to_le_bytes());
                let mut fields = vec![];
                for (base, kind) in [(40, first), (416, second)] {
                    if kind == 3 {
                        put(392, TREE);
                        continue;
                    }
                    if base == 416 {
                        put(392, 1);
                        put(400, 999);
                        fields.push(Storage {
                            address: 999,
                            size: 32,
                        });
                    }
                    let mut slots = vec![];
                    if kind == 0 {
                        put(base, TREE + 1);
                        slots.push((base + 8, false));
                    } else {
                        slots.extend([(base, false), (base + 104, true)]);
                        if kind == 2 {
                            slots.push((base + 144, false));
                        } else {
                            put(base + 144, TREE + 1);
                        }
                    }
                    if base == 416 {
                        slots.push((768, false));
                    }
                    for (at, timeout) in slots {
                        let offset = at + 8;
                        if mask & (1 << (fields.len() - usize::from(base == 416))) != 0 {
                            put(at, TREE);
                            fields.push(if timeout {
                                TimeoutTree { offset }
                            } else {
                                CertificateTree { offset }
                            });
                        } else {
                            put(at, 2);
                            put(offset, at as u64);
                            fields.push(Storage {
                                address: at as u64,
                                size: if timeout { 208 } else { 192 },
                            });
                        }
                    }
                }
                let row = RetainedRow {
                    owner: &image,
                    descriptor: &[0; 50],
                };
                for &fault in &fields {
                    if matches!(fault, Storage { .. }) {
                        continue;
                    }
                    let mut log = vec![];
                    let err = catch_unwind(AssertUnwindSafe(|| {
                        row.expand_release(OwnerEvent::BlockContents, |event| {
                            log.push((event, std::thread::panicking()));
                            if event == fault {
                                std::panic::panic_any(fault);
                            }
                        });
                    }))
                    .unwrap_err();
                    assert_eq!(err.downcast_ref::<Release>(), Some(&fault));
                    let mut cleanup = false;
                    let expected: Vec<_> = fields
                        .iter()
                        .map(|&event| {
                            let item = (event, cleanup);
                            cleanup |= event == fault;
                            item
                        })
                        .collect();
                    assert_eq!(log, expected);
                    cases += 1;
                }
            }
        }
    }
    assert_eq!(cases, 3264);
}
