//! Clean-room Rust 1.95.0 reconstruction harness for 5 previously unmatched
//! node #115 first-party `foundation` (`base/src/*.rs`) FDEs (Refs #3906):
//!   - 0x14c2a40..0x14c2b4c (268 B): base/src/lazy_mutex.rs:46:17 (3-Option<String> closure)
//!   - 0x14c2b50..0x14c2c47 (247 B): base/src/lazy_mutex.rs:46:17 (2-Option<String> closure)
//!   - 0x14c3b30..0x14c3c86 (342 B): base/src/liner.rs:28:38 (`Liner::new`)
//!   - 0x36aaf10..0x36aaff6 (230 B): base/src/wallet.rs:38:55 (heap-backed payload -> sign -> op)
//!   - 0x3d37d70..0x3d37e72 (258 B): base/src/wallet.rs:38:55 (checked marker/number -> sign -> op)
#![allow(dead_code)]

use std::fs::File;
use std::io::BufWriter;
use std::mem::MaybeUninit;
use std::num::NonZeroUsize;
use std::sync::{LazyLock, OnceLock};

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[derive(Debug)]
pub struct Failure([u64; 3]);

pub struct State([u64; 2]);

#[repr(C)]
pub struct Answer([u64; 8], u8);

#[repr(C)]
pub struct Slot<T> {
    pub present: u64,
    pub payload: T,
}

#[repr(C)]
pub struct Context {
    pub first: u64,
    pub reserved: u64,
    pub number: u64,
    pub flags: u8,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u16)]
pub enum Rejection {
    MarkerMismatch = 147,
    NumberMismatch = 96,
}

#[repr(C)]
struct Pending {
    reason: Rejection,
    space: MaybeUninit<[u64; 14]>,
}

#[repr(C)]
pub struct BuiltA {
    pub buf: Vec<u8>,
    pub pad: [u64; 8],
}

#[repr(C)]
pub struct BuiltB {
    pub pad: [u64; 8],
    pub number: u64,
    pub marker: u8,
}

/// Thin 8-byte NonZero error matching `anyhow::Error`'s vtable-headed allocation drop.
#[derive(Debug)]
pub struct ThinErr(NonZeroUsize);

#[repr(C)]
pub struct LockId {
    pub data: [u64; 5],
}

#[repr(C)]
pub struct LazyMutexWrap {
    pub pad: u64,
    pub name: &'static str,
    pub id: OnceLock<LockId>,
}

#[repr(C)]
pub struct PayloadA {
    pub s1: Option<String>,
    pub s2: Option<String>,
    pub s3: Option<String>,
    pub extra: u64,
}

#[repr(C)]
pub struct PayloadB {
    pub s1: Option<String>,
    pub s2: Option<String>,
    pub extra: [u64; 4],
}

#[repr(C)]
pub struct TrackedWrap<P> {
    pub payload: P,
    pub owner: *const LazyMutexWrap,
}

#[repr(C)]
pub struct LinerFull {
    pub fln: String,
    pub writer: Option<BufWriter<File>>,
    pub flush_period: f64,
    pub last_flush_date: u32,
}

unsafe extern "Rust" {
    safe fn ext_wallet_op(out: &mut Answer, state: &State, data: &[u8; 32]);
    safe fn ext_drop_failure(f: &mut Failure);
    safe fn ext_drop_pending(p: &mut Pending);
    safe fn ext_make_a(a: usize, b: usize, c: usize) -> BuiltA;
    safe fn ext_sign_a(data: &BuiltA) -> Result<[u8; 32], Failure>;
    safe fn ext_make_b(req: usize) -> BuiltB;
    safe fn ext_sign_b(data: &BuiltB) -> Result<[u8; 32], Failure>;
    safe fn ext_ensure_parent_dir(fln: &str) -> Result<(), ThinErr>;
    static EXT_FLUSH_PERIOD: LazyLock<f64>;
    safe fn ext_init_lock_id(name: &'static str) -> LockId;
    safe fn ext_is_held(lock_id: &LockId) -> bool;
    safe fn ext_with_tracking_a(
        lock_id: &LockId,
        payload: TrackedWrap<PayloadA>,
        flag: bool,
        loc: &'static std::panic::Location<'static>,
    ) -> bool;
    safe fn ext_with_tracking_b(
        lock_id: &LockId,
        payload: TrackedWrap<PayloadB>,
        flag: bool,
        loc: &'static std::panic::Location<'static>,
    ) -> bool;
}

impl Drop for Failure {
    #[inline(never)]
    fn drop(&mut self) {
        ext_drop_failure(self);
    }
}

impl Drop for Pending {
    #[inline(never)]
    fn drop(&mut self) {
        ext_drop_pending(self);
    }
}

impl Drop for ThinErr {
    #[inline]
    fn drop(&mut self) {
        unsafe {
            let p = self.0.get() as *const *const fn(*mut ());
            let drop_fn: fn(*mut ()) = **p;
            drop_fn(p as *mut ());
        }
    }
}

#[inline(never)]
fn make_a(a: usize, b: usize, c: usize) -> BuiltA {
    ext_make_a(a, b, c)
}

#[inline(never)]
fn sign_a(data: &BuiltA) -> Result<[u8; 32], Failure> {
    ext_sign_a(data)
}

#[inline(never)]
fn make_b(req: usize) -> BuiltB {
    ext_make_b(req)
}

#[inline(never)]
fn sign_b(data: &BuiltB) -> Result<[u8; 32], Failure> {
    ext_sign_b(data)
}

#[inline(never)]
#[track_caller]
pub fn tracking_a(lock_id: &LockId, payload: TrackedWrap<PayloadA>, flag: bool) -> bool {
    ext_with_tracking_a(lock_id, payload, flag, std::panic::Location::caller())
}

#[inline(never)]
#[track_caller]
pub fn tracking_b(lock_id: &LockId, payload: TrackedWrap<PayloadB>, flag: bool) -> bool {
    ext_with_tracking_b(lock_id, payload, flag, std::panic::Location::caller())
}

/// Target 0x14c2a40..0x14c2b4c (268 B): `base/src/lazy_mutex.rs:46:17` (3-Option<String> closure).
#[unsafe(no_mangle)]
pub fn lazy_mutex_run_3str(m: &LazyMutexWrap, payload: PayloadA) -> bool {
    let slot = &m.id;
    let name = m.name;
    let id = slot.get_or_init(move || ext_init_lock_id(name));
    if ext_is_held(id) {
        eprintln!("lazy mutex: {}", m.name);
        return true;
    }
    tracking_a(id, TrackedWrap { payload, owner: m as *const _ }, true)
}

/// Target 0x14c2b50..0x14c2c47 (247 B): `base/src/lazy_mutex.rs:46:17` (2-Option<String> closure).
#[unsafe(no_mangle)]
pub fn lazy_mutex_run_2str(m: &LazyMutexWrap, payload: PayloadB) -> bool {
    let slot = &m.id;
    let name = m.name;
    let id = slot.get_or_init(move || ext_init_lock_id(name));
    if ext_is_held(id) {
        eprintln!("lazy mutex: {}", m.name);
        return true;
    }
    tracking_b(id, TrackedWrap { payload, owner: m as *const _ }, true)
}

/// Target 0x14c3b30..0x14c3c86 (342 B): `base/src/liner.rs:28:38` (`Liner::new`).
#[unsafe(no_mangle)]
pub fn liner_new_with_flush_period(fln: String) -> LinerFull {
    ext_ensure_parent_dir(&fln).unwrap();
    let writer: Option<BufWriter<File>> = None;
    let fln_moved = fln;
    let flush_period = unsafe { *EXT_FLUSH_PERIOD };
    LinerFull {
        fln: fln_moved,
        writer,
        flush_period,
        last_flush_date: 0,
    }
}

/// Target 0x36aaf10..0x36aaff6 (230 B): `base/src/wallet.rs:38:55` (heap-backed payload).
#[unsafe(no_mangle)]
pub fn wallet_sign_heap_payload(out: &mut Answer, a: usize, b: usize, c: usize, state: &State) {
    let built = make_a(a, b, c);
    let hash = sign_a(&built).unwrap();
    ext_wallet_op(out, state, &hash);
}

#[inline(always)]
fn checked_marker_number<T, E: std::fmt::Debug, R>(
    out: &mut Slot<T>,
    expected: u8,
    marker: u8,
    ctx_num: u64,
    req_num: &u64,
    prepare: impl FnOnce() -> Result<[u8; 32], E>,
    write: impl FnOnce(&mut T, &[u8; 32]),
    rejection: impl FnOnce(Rejection) -> R,
) {
    let reason = if expected != marker {
        Rejection::MarkerMismatch
    } else if ctx_num != *req_num {
        Rejection::NumberMismatch
    } else {
        write(&mut out.payload, &prepare().unwrap());
        out.present = 1;
        return;
    };
    let _e = rejection(reason);
    out.present = 0;
}

/// Target 0x3d37d70..0x3d37e72 (258 B): `base/src/wallet.rs:38:55` (checked marker & number).
#[unsafe(no_mangle)]
pub fn wallet_checked_marker_number<'a>(
    dst: &'a mut Slot<Answer>,
    req: usize,
    expected: u8,
    ctx: &Context,
    state: &State,
) -> &'a mut Slot<Answer> {
    let built = make_b(req);
    checked_marker_number(
        dst,
        expected,
        built.marker,
        ctx.number,
        &built.number,
        || sign_b(&built),
        |target, bytes| ext_wallet_op(target, state, bytes),
        |reason| Pending {
            reason,
            space: MaybeUninit::uninit(),
        },
    );
    dst
}

fn main() {
    let mut ans = std::hint::black_box(Answer([0; 8], 0));
    let st = std::hint::black_box(State([0; 2]));
    let ctx = std::hint::black_box(Context {
        first: 0,
        reserved: 0,
        number: 1,
        flags: 0,
    });
    wallet_sign_heap_payload(
        &mut ans,
        std::hint::black_box(1),
        std::hint::black_box(2),
        std::hint::black_box(3),
        &st,
    );
    let mut slot = std::hint::black_box(Slot {
        present: 0,
        payload: ans,
    });
    std::hint::black_box(wallet_checked_marker_number(
        &mut slot,
        std::hint::black_box(1),
        std::hint::black_box(2),
        &ctx,
        &st,
    ));
    std::hint::black_box(liner_new_with_flush_period(std::hint::black_box(
        String::from("a"),
    )));
    let lm = std::hint::black_box(LazyMutexWrap {
        pad: 0,
        name: "m",
        id: OnceLock::new(),
    });
    let pa = std::hint::black_box(PayloadA {
        s1: None,
        s2: None,
        s3: None,
        extra: 0,
    });
    let pb = std::hint::black_box(PayloadB {
        s1: None,
        s2: None,
        extra: [0; 4],
    });
    std::hint::black_box(lazy_mutex_run_3str(&lm, pa));
    std::hint::black_box(lazy_mutex_run_2str(&lm, pb));
    let lid = std::hint::black_box(LockId { data: [0; 5] });
    let pa2 = std::hint::black_box(PayloadA {
        s1: None,
        s2: None,
        s3: None,
        extra: 1,
    });
    let pb2 = std::hint::black_box(PayloadB {
        s1: None,
        s2: None,
        extra: [1; 4],
    });
    std::hint::black_box(tracking_a(
        &lid,
        TrackedWrap {
            payload: pa2,
            owner: &lm as *const _,
        },
        std::hint::black_box(false),
    ));
    std::hint::black_box(tracking_b(
        &lid,
        TrackedWrap {
            payload: pb2,
            owner: &lm as *const _,
        },
        std::hint::black_box(false),
    ));
}
