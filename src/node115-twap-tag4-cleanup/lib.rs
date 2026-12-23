//! Selected cleanup of TWAP-produced tag-4 records on both routes.
//! Valid distinct native allocations and normal-return destructors are premises.
//! This logical model owns its allocations and does not invent native pointers.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Route {
    Perpetual,
    Spot,
}

/// One already constructed tag-4 record. `first_allocation` projects the
/// descriptor at record+0x18/+0x20. The producer's second descriptor is the
/// sentinel 0x8000000000000001 and does not own an allocation on this path.
pub struct Record {
    first_allocation: Option<Box<[u8]>>,
}
impl Record {
    pub fn from_owned_bytes(bytes: Vec<u8>) -> Self {
        let bytes = bytes.into_boxed_slice();
        Self {
            first_allocation: if bytes.is_empty() { None } else { Some(bytes) },
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct Cleanup {
    pub route: Route,
    pub original_count: usize,
    /// Sizes in native record order for the selected first-descriptor frees.
    pub released_sizes: Vec<usize>,
    /// The selected producer always supplies the second-descriptor sentinel.
    pub second_descriptor_frees: usize,
}

/// Detach the input queue, then consume records in order. The source queue is
/// empty before the first selected cleanup, as in both native flush prologues.
/// Assumes successful lookups. Use `drain_perpetual_tag4` to include their failure paths.
pub fn drain_tag4(queue: &mut Vec<Record>, route: Route) -> Cleanup {
    drain(queue, route, || {})
}

/// Project the two clearinghouse lookups per perpetual record. Supply the
/// flusher's index and a non-panicking reader of the current row count.
/// No lookup occurs for an empty queue.
///
/// # Panics
/// An out-of-range index fails the lookup before or after conversion. With
/// panic unwinding the current owner drops first, then the detached tail.
/// The error below identifies the local condition, not native Debug text.
pub fn drain_perpetual_tag4(
    queue: &mut Vec<Record>,
    index: usize,
    mut row_count: impl FnMut() -> usize,
) -> Cleanup {
    drain(queue, Route::Perpetual, || {
        (index < row_count())
            .then_some(())
            .ok_or("clearinghouse index")
            .unwrap();
    })
}

// Moving the payload between checks changes which destructor runs on failure.
// Keep the iterator alive until after the current owner has been released.
fn consume<S, C>(
    queue: &mut Vec<S>,
    mut check: impl FnMut(),
    convert: impl Fn(S) -> C,
    mut release: impl FnMut(C),
) {
    for source in std::mem::take(queue) {
        check();
        let converted = convert(source);
        check();
        release(converted);
    }
}

fn drain(queue: &mut Vec<Record>, route: Route, check: impl FnMut()) -> Cleanup {
    let original_count = queue.len();
    let mut released_sizes = Vec::new();
    consume(
        queue,
        check,
        |record| record.first_allocation,
        |allocation| {
            if let Some(bytes) = allocation {
                released_sizes.push(bytes.len());
                drop(bytes);
            }
        },
    );
    Cleanup {
        route,
        original_count,
        released_sizes,
        second_descriptor_frees: 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn both_routes_detach_and_release_in_record_order() {
        for route in [Route::Perpetual, Route::Spot] {
            let mut q = vec![
                Record::from_owned_bytes(vec![1; 3]),
                Record::from_owned_bytes(vec![]),
                Record::from_owned_bytes(vec![2; 7]),
            ];
            let out = drain_tag4(&mut q, route);
            assert_eq!(
                out,
                Cleanup {
                    route,
                    original_count: 3,
                    released_sizes: vec![3, 7],
                    second_descriptor_frees: 0
                }
            );
            assert!(q.is_empty());
            assert_eq!(q.capacity(), 0);
            assert_eq!(drain_tag4(&mut q, route).original_count, 0);
        }
    }
    #[test]
    fn all_small_allocation_combinations() {
        for mask in 0..256u16 {
            let mut q: Vec<_> = (0..8)
                .map(|i| {
                    Record::from_owned_bytes(vec![
                        i as u8;
                        if mask & (1 << i) != 0 { i + 1 } else { 0 }
                    ])
                })
                .collect();
            let expected: Vec<_> = (0..8)
                .filter(|i| mask & (1 << i) != 0)
                .map(|i| i + 1)
                .collect();
            assert_eq!(
                drain_tag4(&mut q, Route::Perpetual).released_sizes,
                expected
            );
            assert!(q.is_empty());
        }
    }
}

#[cfg(all(test, panic = "unwind"))]
mod guard_tests {
    use super::*;
    use std::panic::{AssertUnwindSafe, catch_unwind};

    #[test]
    fn unsigned_bounds_and_detach() {
        let mut q = Vec::with_capacity(4);
        assert_eq!(
            drain_perpetual_tag4(&mut q, usize::MAX, || unreachable!()).original_count,
            0
        );
        assert_eq!(q.capacity(), 0);
        for (index, counts, reads, fails) in [
            (0, [0, 1], 1, true),
            (2, [2, 3], 1, true),
            (usize::MAX, [1, 1], 1, true),
            (2, [3, 2], 2, true),
            (2, [3, 3], 2, false),
        ] {
            q.push(Record::from_owned_bytes(vec![0; 7]));
            let mut n = 0;
            let result = catch_unwind(AssertUnwindSafe(|| {
                drain_perpetual_tag4(&mut q, index, || {
                    n += 1;
                    counts[n - 1]
                })
            }));
            assert_eq!(result.is_err(), fails);
            if let Ok(out) = result {
                assert_eq!(out.released_sizes, [7]);
                assert_eq!(out.route, Route::Perpetual);
            }
            assert_eq!(n, reads);
            assert_eq!(q.capacity(), 0);
        }
    }

    #[test]
    fn second_record_failure_drops_one_owner_then_tail() {
        use std::cell::RefCell;
        struct Probe<'a>(usize, &'a RefCell<Vec<usize>>);
        impl Drop for Probe<'_> {
            fn drop(&mut self) {
                self.1.borrow_mut().push(self.0);
            }
        }
        for (fail, expected) in [(3, [10, 1, 2, 3]), (4, [10, 11, 2, 3])] {
            let log = RefCell::new(Vec::new());
            let mut q = (0..4).map(|i| Probe(i, &log)).collect();
            let mut reads = 0;
            let result = catch_unwind(AssertUnwindSafe(|| {
                consume(
                    &mut q,
                    || {
                        reads += 1;
                        assert_ne!(reads, fail);
                    },
                    |mut owner| {
                        owner.0 += 10;
                        owner
                    },
                    drop,
                )
            }));
            assert!(result.is_err());
            assert_eq!(reads, fail);
            assert_eq!(*log.borrow(), expected);
            assert_eq!(q.capacity(), 0);
        }
    }
}
