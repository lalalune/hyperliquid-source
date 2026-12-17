#![forbid(unsafe_code)]
use foundation_wave2_ext::{
    ArcPayload1, ENV_STATE, EnvKind, LogOpts, PtrB, Stats, ThinErr, ZstExtDrop, drop_arc1_force,
    flush_before_exit, get_sleep_dur, log_crit, mk_thin_err, new_small, new_stats, wrap_small,
};
use std::fmt;
use std::fs::File;
use std::future::Future;
use std::hint::black_box;
use std::pin::Pin;
use std::sync::{Arc, Once};

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

static INIT: Once = Once::new();

#[inline(never)]
fn init_fn() {
    black_box(1u64);
}

#[inline(never)]
fn spawn_inner(name: &'static str, critical: bool, fut: Pin<Box<dyn Future<Output = ()> + Send>>) {
    #[allow(unused_must_use)]
    {
        black_box((name, critical, fut));
    }
}

#[inline(always)]
fn lu_spawn<F: Future<Output = ()> + Send + 'static>(name: &'static str, critical: bool, fut: F) {
    let boxed: Pin<Box<dyn Future<Output = ()> + Send>> = Box::pin(fut);
    INIT.call_once(init_fn);
    spawn_inner(name, critical, boxed);
}

struct LocalGuard([u64; 2]);
impl Drop for LocalGuard {
    #[inline(never)]
    fn drop(&mut self) {
        if black_box(false) {
            panic!("g");
        }
        black_box(&mut self.0);
    }
}

#[inline(never)]
fn consume(s: Stats) -> u64 {
    black_box(s.data[0])
}

#[inline(never)]
async fn inner_small(x: u64) {
    let _g1 = LocalGuard(black_box([x, 2]));
    let _g2 = LocalGuard(black_box([3, 4]));
    let _g3 = LocalGuard(black_box([5, 6]));
    std::future::pending::<()>().await;
    black_box((&_g1, &_g2, &_g3));
}

#[inline(always)]
async fn run_stats_c(s: Stats) {
    inner_small(consume(s)).await;
}

#[inline(always)]
async fn run_stats_d(s: Stats) {
    let x = consume(s);
    inner_small(x + 1).await;
}

// 1. 0x47833c0..0x47834be (254 B) — base/src/lu.rs:215:36 lu::spawn("lz4_stats", true, ...)
#[inline(never)]
pub fn spawn_47833c0() {
    lu_spawn("lz4_stats", true, run_stats_c(new_stats("tcp_lz4_stats")));
}

// 2. 0x4780990..0x4780aa8 (280 B) — base/src/lu.rs:215:36 lu::spawn("traffic_logger", true, ...)
#[inline(never)]
pub fn spawn_4780990() {
    lu_spawn(
        "traffic_logger",
        true,
        run_stats_d(wrap_small(new_small("tcp_traffic"))),
    );
}

// 3. 0x1564120..0x156421d (253 B) — base/src/u.rs:665:9 crit_if_production!
struct MsgWrap<'a>(fmt::Arguments<'a>);
impl fmt::Display for MsgWrap<'_> {
    #[inline(never)]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_fmt(self.0)
    }
}

#[inline(never)]
pub extern "Rust" fn u_1564120(err: ThinErr) {
    let kind = ENV_STATE.kind;
    if kind != EnvKind::ProdA && kind != EnvKind::ProdB {
        let opts = LogOpts {
            opt: None,
            flag: true,
            extra: [0; 5],
        };
        let inner = MsgWrap(format_args!(
            "prune_evm_checkpoints_if_tarred failed: {err:?}"
        ));
        log_crit(
            &opts,
            format_args!("{inner}"),
            std::panic::Location::caller(),
        );
    }
    drop(err);
}

// 4. 0x1564220..0x15642e2 (194 B) — base/src/u.rs sleep(dur)
#[inline(never)]
pub extern "Rust" fn u_1564220(a: u64) {
    std::thread::sleep(get_sleep_dur(a));
}

// 5. 0x15d6070..0x15d60a7 (55 B) — base/src/lu.rs crash flush & exit(1)
#[inline(never)]
fn finish_crash_vec(v: Vec<u8>) {
    black_box(v);
}

#[inline(never)]
pub extern "Rust" fn lu_15d6070() -> ! {
    flush_before_exit();
    finish_crash_vec(Vec::new());
    std::process::exit(1);
}

// 6. 0x14c56b0..0x14c56e0 (48 B) — base/src/lazy_mutex.rs drop_in_place::<LazyItem2>
#[repr(C)]
pub struct LazyItem2 {
    pub a: Option<String>,
    pub b: Option<String>,
    pub rest: [u64; 4],
}

// 7. 0x14c5640..0x14c5685 (69 B) — base/src/lazy_mutex.rs drop_in_place::<LazyItem3>
#[repr(C)]
pub struct LazyItem3 {
    pub a: Option<String>,
    pub b: Option<String>,
    pub c: Option<String>,
    pub rest: u64,
}

// 8. 0x1569ed0..0x1569f0f (63 B) — base/src/u.rs drop_in_place::<FourOptFiles>
#[repr(C)]
pub struct FourOptFiles {
    pub head: [u32; 3],
    pub f0: Option<File>,
    pub f1: Option<File>,
    pub f2: Option<File>,
    pub f3: Option<File>,
}

// 9. 0x15df8e0..0x15df915 (53 B) — base/src/lu.rs drop_in_place::<OuterZstInnerLocal>
pub struct LocalInnerDrop(pub u64);
impl Drop for LocalInnerDrop {
    #[inline(never)]
    fn drop(&mut self) {
        if black_box(false) {
            panic!("li");
        }
        black_box(&mut self.0);
    }
}

#[repr(C)]
pub struct OuterZstInnerLocal {
    pub z: ZstExtDrop,
    pub inner: LocalInnerDrop,
}

// 10. 0x15d8860..0x15d889f (63 B) — base/src/lu.rs drop_in_place::<TwoExtPtrs>
#[repr(C)]
pub struct TwoExtPtrs {
    pub a: Arc<ArcPayload1>,
    pub b: PtrB,
}

fn main() {
    static DUMMY: u64 = 1;
    if black_box(false) {
        spawn_47833c0();
        spawn_4780990();
        let g: fn(ThinErr) = black_box(u_1564120);
        g(mk_thin_err());
        let f_slp: fn(u64) = black_box(u_1564220);
        f_slp(black_box(1));
        let f_ex: fn() -> ! = black_box(lu_15d6070);
        f_ex();
    }
    let drops: [Box<dyn std::any::Any>; 5] = [
        Box::new(LazyItem2 {
            a: None,
            b: None,
            rest: [0; 4],
        }),
        Box::new(LazyItem3 {
            a: None,
            b: None,
            c: None,
            rest: 0,
        }),
        Box::new(FourOptFiles {
            head: [0; 3],
            f0: None,
            f1: None,
            f2: None,
            f3: None,
        }),
        Box::new(OuterZstInnerLocal {
            z: ZstExtDrop,
            inner: LocalInnerDrop(1),
        }),
        Box::new(TwoExtPtrs {
            a: Arc::new(ArcPayload1(1)),
            b: PtrB(&DUMMY),
        }),
    ];
    black_box(drops);
    if black_box(false) {
        drop_arc1_force(Arc::new(ArcPayload1(1)));
    }
    black_box(new_stats(black_box("other")));
    black_box(wrap_small(new_small(black_box("other"))));
    let g = LocalGuard([0, 0]);
    spawn_inner(
        black_box("x"),
        black_box(false),
        Box::pin(async move {
            black_box(&g);
        }),
    );
    log_crit(
        black_box(&LogOpts {
            opt: Some(1),
            flag: false,
            extra: [1; 5],
        }),
        format_args!("b"),
        std::panic::Location::caller(),
    );
}
