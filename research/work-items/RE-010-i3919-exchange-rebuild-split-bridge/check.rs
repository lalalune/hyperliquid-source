#[path = "recovery.rs"]
mod recovery;
use recovery::*;
use std::cell::RefCell;
use std::ptr::null_mut;
#[derive(Default)]
struct State {
    trace: Vec<&'static str>,
    seen: Vec<usize>,
    releases: Vec<usize>,
    pair: Option<Pair>,
    allocs: Vec<(usize, usize)>,
    fail_map: bool,
    fail_join: bool,
}
thread_local! {
    static STATE: RefCell<State> = RefCell::new(State::default());
    static WORKER: RefCell<[usize; 36]> = const { RefCell::new([0;36]) };
    static REGISTRY: RefCell<[usize; 66]> = const { RefCell::new([0;66]) };
    static SLOT: RefCell<usize> = const { RefCell::new(0) };
    static FALLBACK: RefCell<usize> = const { RefCell::new(0) };
}
fn empty() -> List {
    List {
        head: null_mut(),
        tail: null_mut(),
        len: 0,
    }
}
#[no_mangle]
unsafe fn funding_map(rows: *mut [u8; 152], len: usize, f: Folder) -> Folder {
    STATE.with(|s| {
        let mut s = s.borrow_mut();
        s.trace.push("map");
        assert_eq!((f.capacity, f.rows as usize, f.len), (0, 8, 0));
        s.seen = vec![rows as usize, len, f.op, f.extra];
        if s.fail_map {
            panic!("injected map failure")
        }
    });
    Folder {
        capacity: 17,
        rows: core::ptr::without_provenance_mut(0x8888),
        len: 12,
        op: 999,
        extra: 999,
    }
}
#[no_mangle]
unsafe fn funding_finish(f: Folder) -> List {
    STATE.with(|s| {
        let mut s = s.borrow_mut();
        s.trace.push("finish");
        assert_eq!((f.capacity, f.rows as usize, f.len), (17, 0x8888, 12));
        assert_eq!((f.op, f.extra), (s.seen[2], s.seen[3]));
    });
    empty()
}
#[no_mangle]
unsafe fn funding_join(j: &Jobs) -> Pair {
    STATE.with(|s| {
        let mut s = s.borrow_mut();
        s.trace.push("join");
        assert_eq!(j.right_offset, j.left_len_ref);
        assert_eq!(j.right_budget, j.left_budget);
        assert_eq!((j.right_op, j.right_extra), (j.left_op, j.left_extra));
        s.seen = vec![
            *j.total,
            *j.right_offset,
            (*j.right_budget).budget,
            j.right_rows as usize,
            j.right_len,
            j.right_op,
            j.right_extra,
            j.left_rows as usize,
            j.left_len,
            (*j.right_budget).minimum,
        ];
        if s.fail_join {
            panic!("injected join failure")
        }
        s.pair.take().unwrap_or(Pair {
            left: empty(),
            right: empty(),
        })
    })
}
#[no_mangle]
unsafe fn funding_tls(i: usize) -> *const *const u8 {
    assert_eq!(i, 0);
    STATE.with(|s| s.borrow_mut().trace.push("tls"));
    SLOT.with(|s| s.as_ptr().cast())
}
#[no_mangle]
unsafe fn funding_registry() -> *const *const u8 {
    STATE.with(|s| s.borrow_mut().trace.push("registry"));
    FALLBACK.with(|s| s.as_ptr().cast())
}
#[no_mangle]
unsafe fn funding_split_panic() -> ! {
    STATE.with(|s| s.borrow_mut().trace.push("panic"));
    panic!("split exceeds producer")
}
#[no_mangle]
unsafe fn funding_release(p: *mut u8, n: usize, a: usize) {
    assert_eq!(a, 0);
    STATE.with(|s| {
        let mut s = s.borrow_mut();
        let i = s
            .allocs
            .iter()
            .position(|&(q, b)| q == p as usize && b == n)
            .expect("wrong or duplicate release");
        s.allocs.remove(i);
        s.releases.push(n);
        if n == 40 {
            let node = &*p.cast::<Node>();
            if !node.next.is_null() {
                assert!((*node.next).prev.is_null());
            }
        }
    });
    std::alloc::dealloc(p, std::alloc::Layout::from_size_align(n, 8).unwrap());
}
unsafe fn alloc(n: usize) -> *mut u8 {
    let p = std::alloc::alloc_zeroed(std::alloc::Layout::from_size_align(n, 8).unwrap());
    assert!(!p.is_null());
    STATE.with(|s| s.borrow_mut().allocs.push((p as usize, n)));
    p
}
unsafe fn node(cap: usize, len: usize, records: usize) -> *mut Node {
    let p = alloc(40).cast::<Node>();
    let rows = if cap == 0 {
        core::ptr::without_provenance_mut(8)
    } else {
        alloc(cap * 104).cast::<[usize; 13]>()
    };
    p.write(Node {
        capacity: cap,
        rows,
        len,
        next: null_mut(),
        prev: null_mut(),
    });
    for i in 0..len {
        if records > 0 {
            (*rows.add(i))[3] = records;
            (*rows.add(i))[4] = alloc(records * 72) as usize;
        }
    }
    if cap > len {
        (*rows.add(len))[3] = 999;
        (*rows.add(len))[4] = 1;
    }
    p
}
fn reset(workers: usize, local: bool) {
    STATE.with(|s| {
        assert!(s.borrow().allocs.is_empty());
        *s.borrow_mut() = State::default();
    });
    REGISTRY.with(|r| {
        r.borrow_mut()[65] = workers;
        let p = r.as_ptr() as usize;
        WORKER.with(|w| w.borrow_mut()[34] = p);
        FALLBACK.with(|f| *f.borrow_mut() = p);
    });
    WORKER.with(|w| SLOT.with(|s| *s.borrow_mut() = if local { w.as_ptr() as usize } else { 0 }));
}
fn main() {
    unsafe {
        std::panic::set_hook(Box::new(|_| {}));
        assert_eq!(
            (
                size_of::<Node>(),
                size_of::<Folder>(),
                size_of::<Jobs>(),
                size_of::<Pair>()
            ),
            (40, 40, 104, 48)
        );
        let mut rows = [[0u8; 152]; 16];
        let p = rows.as_mut_ptr();
        let mut cases = 0;
        for total in 0..=16 {
            for minimum in [0, 1, 4, 9, usize::MAX] {
                for budget in [0, 1, 2, 7, usize::MAX] {
                    for migrated in [false, true] {
                        for local in [false, true] {
                            for workers in [0, 1, 8, usize::MAX] {
                                reset(workers, local);
                                let result =
                                    funding_bridge(total, migrated, budget, minimum, p, 16, 73, 91);
                                assert!(result.head.is_null() && result.tail.is_null());
                                let serial = total / 2 < minimum || (!migrated && budget == 0);
                                STATE.with(|s| {
                                    let s = s.borrow();
                                    if serial {
                                        assert_eq!(s.trace, ["map", "finish"]);
                                        assert_eq!(s.seen, [p as usize, 16, 73, 91]);
                                    } else {
                                        let expected = if migrated {
                                            (budget / 2).max(workers)
                                        } else {
                                            budget / 2
                                        };
                                        assert_eq!(
                                            s.seen,
                                            [
                                                total,
                                                total / 2,
                                                expected,
                                                p.add(total / 2) as usize,
                                                16 - total / 2,
                                                73,
                                                91,
                                                p as usize,
                                                total / 2,
                                                minimum
                                            ]
                                        );
                                        assert_eq!(
                                            s.trace,
                                            if migrated {
                                                if local {
                                                    vec!["tls", "join"]
                                                } else {
                                                    vec!["tls", "registry", "join"]
                                                }
                                            } else {
                                                vec!["join"]
                                            }
                                        );
                                    }
                                });
                                cases += 1;
                            }
                        }
                    }
                }
            }
        }
        // Underflow is checked after the optional worker refresh, before join.
        for total in [2, 17, usize::MAX] {
            for migrated in [false, true] {
                reset(4, true);
                let r = std::panic::catch_unwind(|| {
                    funding_bridge(total, migrated, 1, 0, p, 0, 73, 91)
                });
                assert!(r.is_err());
                STATE.with(|s| {
                    assert_eq!(
                        s.borrow().trace,
                        if migrated {
                            vec!["tls", "panic"]
                        } else {
                            vec!["panic"]
                        }
                    )
                });
                cases += 1;
            }
        }
        // Owned list transfer covers both empty, left only, right only, both,
        // count wrapping, and head-with-null-tail disposal including spare capacity.
        for left_mode in 0..4 {
            for right_present in [false, true] {
                for wraps in [false, true] {
                    reset(4, true);
                    let a = if left_mode == 0 {
                        null_mut()
                    } else {
                        node(3, 2, 2)
                    };
                    let b = if right_present {
                        node(0, 0, 0)
                    } else {
                        null_mut()
                    };
                    if left_mode == 3 {
                        let next = node(0, 0, 0);
                        (*a).next = next;
                        (*next).prev = a;
                    }
                    let left = List {
                        head: a,
                        tail: if left_mode >= 2 { null_mut() } else { a },
                        len: if wraps { usize::MAX } else { 2 },
                    };
                    let right = List {
                        head: b,
                        tail: b,
                        len: 3,
                    };
                    STATE.with(|s| s.borrow_mut().pair = Some(Pair { left, right }));
                    let r = funding_bridge(4, false, 1, 1, p, 4, 73, 91);
                    if left.tail.is_null() {
                        assert_eq!((r.head, r.tail, r.len), (b, b, 3));
                        STATE.with(|s| {
                            let s = s.borrow();
                            assert_eq!(
                                s.releases,
                                match left_mode {
                                    2 => vec![144, 144, 312, 40],
                                    3 => vec![144, 144, 312, 40, 40],
                                    _ => vec![],
                                }
                            );
                        });
                    } else {
                        assert_eq!(r.head, a);
                        assert_eq!(r.tail, if right_present { b } else { a });
                        assert_eq!(
                            r.len,
                            if right_present {
                                left.len.wrapping_add(3)
                            } else {
                                left.len
                            }
                        );
                        if right_present {
                            assert_eq!((*a).next, b);
                            assert_eq!((*b).prev, a);
                        }
                        assert!(STATE.with(|s| s.borrow().releases.is_empty()));
                    }
                    // Dispose remaining fixture ownership without invoking target code.
                    let outstanding = STATE.with(|s| std::mem::take(&mut s.borrow_mut().allocs));
                    for (q, n) in outstanding {
                        std::alloc::dealloc(
                            q as *mut u8,
                            std::alloc::Layout::from_size_align(n, 8).unwrap(),
                        );
                    }
                    cases += 1;
                }
            }
        }
        for serial in [false, true] {
            reset(4, true);
            STATE.with(|s| {
                let mut s = s.borrow_mut();
                s.fail_map = serial;
                s.fail_join = !serial;
            });
            assert!(std::panic::catch_unwind(|| funding_bridge(
                4,
                false,
                1,
                if serial { 3 } else { 1 },
                p,
                4,
                73,
                91
            ))
            .is_err());
            STATE.with(|s| {
                assert_eq!(
                    s.borrow().trace,
                    if serial { vec!["map"] } else { vec!["join"] }
                )
            });
            cases += 1;
        }
        println!("{cases} boundary/ownership cases passed");
    }
}
