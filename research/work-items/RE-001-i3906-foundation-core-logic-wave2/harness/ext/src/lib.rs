#![forbid(unsafe_code)]
use std::fmt;
use std::hint::black_box;
use std::sync::{Arc, LazyLock};
use std::time::Duration;

pub struct Stats {
    pub data: [u64; 33], // 0x108 bytes
}

impl Drop for Stats {
    #[inline(never)]
    fn drop(&mut self) {
        if black_box(false) {
            panic!("drop");
        }
        black_box(&mut self.data);
    }
}

pub struct SmallStats {
    pub data: [u64; 22], // 0xb0 bytes
}

#[inline(never)]
pub fn new_stats(name: &str) -> Stats {
    black_box(Stats {
        data: [name.len() as u64; 33],
    })
}

#[inline(never)]
pub fn new_small(name: &str) -> SmallStats {
    black_box(SmallStats {
        data: [name.len() as u64; 22],
    })
}

#[inline(never)]
pub fn wrap_small(s: SmallStats) -> Stats {
    let v = s.data[0];
    black_box(Stats { data: [v; 33] })
}

pub struct Vtable {
    pub drop_fn: fn(&ThinErrInner),
}

pub struct ThinErrInner {
    pub vtable: &'static Vtable,
}

pub struct ThinErr(pub &'static ThinErrInner);

impl fmt::Debug for ThinErr {
    #[inline(never)]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("err")
    }
}

impl Drop for ThinErr {
    #[inline(always)]
    fn drop(&mut self) {
        (self.0.vtable.drop_fn)(self.0);
    }
}

#[repr(u8)]
#[derive(Copy, Clone, PartialEq, Eq)]
#[allow(dead_code)]
pub enum EnvKind {
    E0 = 0, E1, E2, E3, E4, E5, E6, E7, E8, E9,
    E10, E11, E12, E13, E14, E15, E16, E17, E18,
    ProdA = 19,
    ProdB = 20,
    E21 = 21,
}

#[repr(C)]
pub struct EnvState {
    pub pad: [u64; 9], // 0x48 bytes
    pub kind: EnvKind, // +0x48
}

pub static ENV_STATE: LazyLock<EnvState> = LazyLock::new(|| {
    black_box(EnvState {
        pad: [0; 9],
        kind: EnvKind::E0,
    })
});

#[repr(C)]
pub struct LogOpts {
    pub opt: Option<u64>,
    pub flag: bool,
    pub extra: [u8; 5],
}

#[inline(never)]
pub fn log_crit(
    opts: &LogOpts,
    msg: fmt::Arguments<'_>,
    loc: &'static std::panic::Location<'static>,
) {
    black_box((opts, msg, loc));
}

#[inline(never)]
pub fn mk_thin_err() -> ThinErr {
    static VT: Vtable = Vtable {
        drop_fn: |x| {
            black_box(x);
        },
    };
    static INNER: ThinErrInner = ThinErrInner { vtable: &VT };
    black_box(ThinErr(&INNER))
}

#[inline(never)]
pub fn get_sleep_dur(a: u64) -> Duration {
    black_box(Duration::new(a, (a as u32) % 1_000_000_000))
}

#[inline(never)]
pub fn flush_before_exit() {
    black_box(1u64);
}

pub struct ZstExtDrop;
impl Drop for ZstExtDrop {
    #[inline(never)]
    fn drop(&mut self) {
        if black_box(false) {
            panic!("zst");
        }
        black_box(self);
    }
}

pub struct PtrB(pub &'static u64);

#[inline(never)]
pub extern "C" fn free_ptr_b(p: &'static u64) {
    black_box(p);
}

impl Drop for PtrB {
    #[inline(always)]
    fn drop(&mut self) {
        free_ptr_b(self.0);
    }
}

pub struct ArcPayload1(pub u64);
impl Drop for ArcPayload1 {
    #[inline(never)]
    fn drop(&mut self) {
        if black_box(false) {
            panic!("ap1");
        }
        black_box(&mut self.0);
    }
}

#[inline(never)]
pub fn drop_arc1_force(a: Arc<ArcPayload1>) {
    drop(black_box(a));
}
