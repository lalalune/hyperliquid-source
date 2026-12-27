#![forbid(unsafe_code)]
use std::cell::UnsafeCell;
use std::collections::HashMap;
use std::num::NonZeroU64;
use std::sync::Arc;
use std::time::Duration;

#[global_allocator]
static ALLOC: jem::Jemalloc = jem::Jemalloc;

struct LargeMap([u64; 6]);
impl Drop for LargeMap {
    #[inline(never)]
    fn drop(&mut self) {
        std::hint::black_box(self);
    }
}

enum HybridTail {
    Small(Vec<[u64; 5]>, [u64; 4]),
    Large(LargeMap),
}

struct ObserverLock(NonZeroU64, [u64; 84]);
impl Drop for ObserverLock {
    #[inline(never)]
    fn drop(&mut self) {
        std::hint::black_box(self);
    }
}

struct RollingWriter([u64; 22]);
impl Drop for RollingWriter {
    #[inline(never)]
    fn drop(&mut self) {
        std::hint::black_box(self);
    }
}

#[repr(u64)]
enum HugeNiche {
    A = 0,
    B = 1,
}

struct InnerOpt {
    table: HashMap<[u64; 5], u64>,
    writer: RollingWriter,
    a1: NonZeroU64,
    a2: NonZeroU64,
    dur: Duration,
}

#[repr(C)]
struct OptRecord {
    ts: u64,
    inner: InnerOpt,
}

struct TargetState {
    hybrid: UnsafeCell<HybridTail>,
    p0: (HugeNiche, u64),
    name: String,
    lock_reg: reg::LockReg,
    obs1: ObserverLock,
    obs2: ObserverLock,
    opt_rec: Option<OptRecord>,
    p1: (NonZeroU64, [u64; 2]),
}

#[inline(never)]
fn drop_arc(x: Arc<TargetState>) {
    drop(x);
}

fn main() {
    let x = Arc::new(TargetState {
        hybrid: UnsafeCell::new(HybridTail::Small(Vec::new(), [0; 4])),
        p0: (HugeNiche::A, 0),
        name: String::new(),
        lock_reg: reg::LockReg(NonZeroU64::new(1).unwrap(), [0; 4]),
        obs1: ObserverLock(NonZeroU64::new(1).unwrap(), [0; 84]),
        obs2: ObserverLock(NonZeroU64::new(1).unwrap(), [0; 84]),
        opt_rec: None,
        p1: (NonZeroU64::new(1).unwrap(), [0; 2]),
    });
    std::hint::black_box(&x);
    drop_arc(x);
}
