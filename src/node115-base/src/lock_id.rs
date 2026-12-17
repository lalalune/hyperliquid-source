//! Lock diagnostics from node #115. The stack belongs to one thread, while
//! names and the first observed order of each pair are shared across threads.

use crate::limited_display::LimitedDisplay;
use crate::occurrences::occurrence;
use std::cell::RefCell;
use std::collections::HashMap;
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{LazyLock, RwLock};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(C)]
pub struct CodeLocation {
    pub fln: &'static str,
    pub line: u32,
}

/// The inner key at 0x154c726. Neither the detection flag nor the lock's
/// display name is part of the key copied into the thread-local stack.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct LockIdentity {
    // Hash order is serial, file, line. Rust lays out the serial at +24.
    pub serial: u64,
    pub location: CodeLocation,
}

static NEXT_ID: AtomicU64 = AtomicU64::new(0);
static NAMES: LazyLock<RwLock<HashMap<LockIdentity, String>>> =
    LazyLock::new(|| RwLock::new(HashMap::new()));

impl LockIdentity {
    fn name(self) -> String {
        NAMES
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(&self)
            .cloned()
            .unwrap_or_else(|| {
                eprintln!("bad lock_id_ref {}", self.serial);
                format!("unknown({})", self.serial)
            })
    }
}

impl fmt::Debug for LockIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self { serial, location } = self;
        write!(f, "Id({}, {}, {:?})", self.name(), serial, location)
    }
}

#[derive(Debug)]
pub struct LockId {
    inner: LockIdentity,
    pub deadlock_detection: bool,
}

impl Drop for LockId {
    fn drop(&mut self) {
        NAMES
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&self.inner);
        // 0x1551b21 and 0x1551b89 remove both outgoing and incoming edges.
        ORDER
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .retain(|&(a, b), _| a != self.inner && b != self.inner);
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct LockLocation {
    pub id: LockIdentity,
    pub call_location: CodeLocation,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct LockOrderWitness {
    pub a_lock_code_location: CodeLocation,
    pub b_lock_code_location: CodeLocation,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LockOrderingViolation {
    pub reverse_edge: (LockIdentity, LockIdentity),
    pub reverse_witness: LockOrderWitness,
    pub lock_a: LockLocation,
    pub lock_b: LockLocation,
}

type Edges = HashMap<(LockIdentity, LockIdentity), LockOrderWitness>;
static ORDER: LazyLock<RwLock<Edges>> = LazyLock::new(|| RwLock::new(HashMap::new()));

thread_local! {
    static HELD: RefCell<Vec<LockLocation>> = const { RefCell::new(Vec::new()) };
}

/// 0x154b3b0 checks forward under a read lock, then reverse under a
/// write lock. A reversal is reported without recording a conflicting edge.
fn observe(lock_a: &LockLocation, lock_b: LockLocation) -> Option<LockOrderingViolation> {
    let edge = (lock_a.id, lock_b.id);
    let reverse_edge = (lock_b.id, lock_a.id);
    if ORDER
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .contains_key(&edge)
    {
        return None;
    }
    let mut edges = ORDER.write().unwrap_or_else(|e| e.into_inner());
    if let Some(&reverse_witness) = edges.get(&reverse_edge) {
        return Some(LockOrderingViolation {
            reverse_edge,
            reverse_witness,
            lock_a: *lock_a,
            lock_b,
        });
    }
    edges.entry(edge).or_insert_with(|| LockOrderWitness {
        a_lock_code_location: lock_a.call_location,
        b_lock_code_location: lock_b.call_location,
    });
    drop(edges);
    None
}

// Source file and line are the actual keys passed to 0x1563d10.
macro_rules! diagnostic {
    ($line:literal) => {{
        let site = CodeLocation {
            fln: "base/src/lock_id.rs",
            line: $line,
        };
        occurrence(site, std::time::Instant::now())
    }};
}

// At 0x156f3ba the guard takes the optional callback before it
// borrows the stack. Releasing an empty guard has no effect.
struct Pop<F: FnOnce()>(Option<F>);
impl<F: FnOnce()> Drop for Pop<F> {
    #[inline(never)]
    fn drop(&mut self) {
        if let Some(pop) = self.0.take() {
            pop();
        }
    }
}

impl LockId {
    /// 0x154c700 starts with detection off, including for named locks.
    #[track_caller]
    pub fn new(name: String) -> Self {
        let caller = std::panic::Location::caller();
        let serial = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let inner = LockIdentity {
            serial,
            location: CodeLocation {
                fln: caller.file(),
                line: caller.line(),
            },
        };
        let id = Self {
            inner,
            deadlock_detection: false,
        };
        NAMES
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert(id.inner, name);
        id
    }

    pub fn identity(&self) -> LockIdentity {
        self.inner
    }

    /// 0x154cd10 skips the stack entirely for an untracked lock.
    pub fn is_held(&self) -> bool {
        self.deadlock_detection
            && HELD.with(|held| held.borrow().iter().any(|row| row.id == self.inner))
    }

    pub fn held_locks() -> Vec<LockLocation> {
        HELD.with(|held| held.borrow().clone())
    }

    /// Track the scope of a lock operation. As at 0x15d38ce, the
    /// diagnostic list is released before the operation starts.
    #[track_caller]
    pub fn scoped<R>(&self, run: impl FnOnce() -> R) -> R {
        self.worker_scope(run, true, || false)
    }

    /// Run a scoped operation with the recursion flag and pair diagnostics
    /// available to the caller. This only tracks order, it does not acquire
    /// the underlying application lock.
    #[track_caller]
    pub fn with_tracking<R>(&self, run: impl FnOnce(bool, &[LockOrderingViolation]) -> R) -> R {
        self.track(
            |(recursive, violations): (bool, Vec<LockOrderingViolation>)| {
                run(recursive, &violations)
            },
            true,
            || false,
        )
    }

    /// Check worker policy after pushing the lock, before running the payload.
    /// Pass a lazy Rayon check such as `|| rayon_core::current_thread_index().is_some()`.
    /// A disallowed worker reports at the external call site and still runs.
    #[track_caller]
    pub fn worker_scope<R>(
        &self,
        run: impl FnOnce() -> R,
        allow_rayon: bool,
        is_worker: impl FnOnce() -> bool,
    ) -> R {
        self.track(|()| run(), allow_rayon, is_worker)
    }

    #[track_caller]
    fn track<T: TrackingDetails, R>(
        &self,
        run: impl FnOnce(T) -> R,
        allow_rayon: bool,
        is_worker: impl FnOnce() -> bool,
    ) -> R {
        if !self.deadlock_detection {
            return run(T::capture(false, Vec::new()));
        }
        let caller = std::panic::Location::caller();
        let call_location = CodeLocation {
            fln: caller.file(),
            line: caller.line(),
        };
        let (_guard, detail) = HELD.with(|held| {
            let (recursive, violations) = {
                let stack = held.borrow();
                if stack.iter().any(|row| row.id == self.inner) {
                    (true, Vec::new())
                } else {
                    (
                        false,
                        stack
                            .iter()
                            .filter_map(|row| {
                                observe(
                                    row,
                                    LockLocation {
                                        id: self.inner,
                                        call_location,
                                    },
                                )
                            })
                            .collect(),
                    )
                }
            };
            if !violations.is_empty()
                && let Some(n) = diagnostic!(95)
            {
                eprintln!(
                    "[error] {} @@ [lock_ordering_violations: {:?}] n_occurrences={n}",
                    LimitedDisplay(format_args!("lock ordering violations")),
                    LimitedDisplay(&violations)
                );
            }
            held.borrow_mut().push(LockLocation {
                id: self.inner,
                call_location,
            });
            let pop = Pop(Some(|| {
                let popped = HELD.with(|held| held.borrow_mut().pop());
                if popped.map(|row| row.id) != Some(self.inner)
                    && let Some(n) = diagnostic!(103)
                {
                    eprintln!(
                        "[error] {} @@ [self: {:?}] @ [popped_lock_id: {:?}] n_occurrences={n}",
                        LimitedDisplay(format_args!("bad lock_id")),
                        LimitedDisplay(&self),
                        LimitedDisplay(&popped)
                    );
                }
            }));
            if recursive {
                let stack = held.borrow().clone();
                if let Some(n) = diagnostic!(109) {
                    eprintln!(
                        "[error] {} @@ [self: {:?}] @ [stack: {:?}] n_occurrences={n}",
                        LimitedDisplay(format_args!("recursive lock")),
                        LimitedDisplay(&self),
                        LimitedDisplay(&stack)
                    );
                }
            }
            (pop, T::capture(recursive, violations))
        });
        if !allow_rayon && is_worker() {
            let stack = HELD.with(|held| held.borrow().clone());
            let site = CodeLocation {
                fln: caller.file(),
                line: caller.line(),
            };
            if let Some(n) = occurrence(site, std::time::Instant::now()) {
                eprintln!(
                    "[error] {} @@ [self: {:?}] @ [stack: {:?}] n_occurrences={n}",
                    LimitedDisplay(format_args!("unexpected rayon thread index")),
                    LimitedDisplay(&self),
                    LimitedDisplay(&stack)
                );
            }
        }
        run(detail)
    }
}

// Only the inspection callback keeps the vector past the TLS access.
// In ordinary scopes the worker diagnostic runs after that vector is dropped.
trait TrackingDetails: Sized {
    fn capture(recursive: bool, violations: Vec<LockOrderingViolation>) -> Self;
}

impl TrackingDetails for () {
    fn capture(_: bool, _: Vec<LockOrderingViolation>) {}
}

impl TrackingDetails for (bool, Vec<LockOrderingViolation>) {
    fn capture(recursive: bool, violations: Vec<LockOrderingViolation>) -> Self {
        (recursive, violations)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn release_reports_missing_and_wrong_rows_after_removing_them() {
        const CHILD: &str = "NODE115_TEST_LOCK_RELEASE";
        if std::env::var_os(CHILD).is_some() {
            let mut id = LockId::new("intended".to_owned());
            id.deadlock_detection = true;
            let other = LockId::new("substitute".to_owned());
            for call in 1..=4 {
                id.with_tracking(|_, _| {
                    HELD.with(|held| {
                        let mut stack = held.borrow_mut();
                        if call == 2 {
                            stack.last_mut().unwrap().id = other.identity();
                        } else {
                            stack.clear();
                        }
                    });
                });
                assert!(LockId::held_locks().is_empty());
            }
            return;
        }
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "lock_id::tests::release_reports_missing_and_wrong_rows_after_removing_them",
                "--nocapture",
            ])
            .env(CHILD, "1")
            .output()
            .unwrap();
        assert!(output.status.success());
        let stderr = String::from_utf8(output.stderr).unwrap();
        let lines = stderr.lines().collect::<Vec<_>>();
        assert_eq!(lines.len(), 3);
        for (line, count) in lines.iter().zip([1, 2, 4]) {
            assert!(line.starts_with("[error] bad lock_id @@ [self: LockId"));
            assert!(line.contains("Id(intended,"));
            assert!(line.ends_with(&format!("] n_occurrences={count}")));
            if count == 2 {
                assert!(line.contains("[popped_lock_id: Some(LockLocation"));
                assert!(line.contains("Id(substitute,"));
            } else {
                assert!(line.contains("[popped_lock_id: None]"));
            }
        }
    }

    #[test]
    fn release_forgets_both_directions_but_keeps_unrelated_pairs() {
        let mut locks = ["a", "b", "c"].map(|name| LockId::new(name.to_owned()));
        for lock in &mut locks {
            lock.deadlock_detection = true;
        }
        let [a, b, c] = locks;
        let (x, y, z) = (a.identity(), b.identity(), c.identity());
        a.with_tracking(|_, _| b.with_tracking(|_, _| c.with_tracking(|_, _| ())));
        assert!(ORDER.read().unwrap().contains_key(&(x, y)));
        assert!(ORDER.read().unwrap().contains_key(&(y, z)));
        drop(b);
        let edges = ORDER.read().unwrap();
        assert!(!edges.contains_key(&(x, y)));
        assert!(!edges.contains_key(&(y, z)));
        assert!(edges.contains_key(&(x, z)));
    }
}

/// The Debug vtables select the representation of the identity in each diagnostic.
/// The tracked records above stay concrete. A derive on a generic type loses the
/// trivial copy that 0x15d3400 uses to clone the stack.
pub mod diagnostic {
    use super::{CodeLocation, LockOrderWitness};

    /// Acquisition paired with a lookup key for the name registry (`0x15440e0`).
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub struct LockLocation<Id> {
        pub id: Id,
        pub call_location: CodeLocation,
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct LockOrderingViolation<Id> {
        pub reverse_edge: (Id, Id),
        pub reverse_witness: LockOrderWitness,
        pub lock_a: LockLocation<Id>,
        pub lock_b: LockLocation<Id>,
    }

    /// Lock identifier with deadlock-detection toggle (`0x1544000`).
    #[derive(Clone, Debug, PartialEq, Eq, Hash)]
    pub struct LockId<Inner> {
        pub inner: Inner,
        pub deadlock_detection: bool,
    }
}

#[path = "lock_id/held.rs"]
pub mod held;
#[path = "lock_id/name.rs"]
pub mod name;
#[path = "lock_id/order.rs"]
pub mod order;
#[path = "lock_id/registry.rs"]
mod registry;
#[path = "lock_id/snapshot.rs"]
pub mod snapshot;
