// Lock diagnostics from node #115. The stack belongs to one thread, while
// names and the first observed order of each pair are shared across threads.

use crate::limited_display::LimitedDisplay;
use crate::occurrences::occurrence;
use std::cell::RefCell;
use std::collections::HashMap;
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{LazyLock, RwLock};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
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

    /// Check worker policy after pushing the lock, before running the payload.
    /// Pass a lazy Rayon check such as `|| rayon_core::current_thread_index().is_some()`.
    /// A disallowed worker reports at the external call site and still runs.
    #[inline]
    #[track_caller]
    pub fn worker_scope<R>(
        &self,
        run: impl FnOnce() -> R,
        allow_rayon: bool,
        is_worker: impl FnOnce() -> bool,
    ) -> R {
        let this = self;
        include!("tracker.rs")
    }
}

/// The tracker body as a function of its own. As an impl for `LocalKey` it shares the codegen unit of `LocalKey::with`.
pub trait Tracker {
    fn tracked<const N: usize, R, F: FnOnce() -> R, W: FnOnce() -> bool>(this: &LockId, run: F, allow_rayon: bool, is_worker: W) -> R;
}
impl Tracker for std::thread::LocalKey<()> {
    #[inline(never)]
    #[track_caller]
    fn tracked<const N: usize, R, F: FnOnce() -> R, W: FnOnce() -> bool>(this: &LockId, run: F, allow_rayon: bool, is_worker: W) -> R {
        include!("tracker.rs")
    }
}
