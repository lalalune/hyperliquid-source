#![allow(dead_code, improper_ctypes)]
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
use node115_base::daily_liner::DailyLiner as Writer;
// Layout witness. Only the option, owned fields and drop offsets are used.
#[repr(C)]
pub struct Observer {
    secondary: Option<f64>,
    last: Option<(u64, u64)>,
    name: String,
    buckets: Vec<f64>,
    count: u64,
    other: Vec<u64>,
    total: [u64; 4],
    a: Option<Writer>,
    b: Option<Writer>,
    tail: [u64; 13],
}
pub struct Sampler(
    Observer,
    Observer,
    Observer,
    Option<(std::num::NonZeroI32, u32, u32)>,
    Writer,
);
// ABI boundaries for 0x1548bb0 and 0x1546700. Never execute this probe.
unsafe extern "Rust" {
    fn observe(mode: bool, name: &str, seconds: f64) -> Observer;
    fn daily(name: &str) -> Writer;
}
#[unsafe(no_mangle)]
pub unsafe fn timing(prefix: &str, seconds: f64) -> Sampler {
    unsafe {
        Sampler(
            observe(false, &format!("{prefix}_block_duration"), 1.),
            observe(true, &format!("{prefix}_backlog_from_node"), 1.),
            observe(false, &format!("{prefix}_begin_block_to_commit"), 0.06).secondary(seconds),
            None,
            daily(&format!("{prefix}_block_times")),
        )
    }
}

impl Observer {
    fn secondary(mut self, seconds: f64) -> Self {
        self.secondary = Some(seconds);
        self
    }
}
#[unsafe(no_mangle)]
pub fn retain() {
    std::hint::black_box(std::ptr::drop_in_place::<Writer> as *const ());
}

const _: () = {
    assert!(size_of::<Writer>() == 176);
    assert!(size_of::<Observer>() == 608);
    assert!(std::mem::offset_of!(Observer, a) == 0x98);
    assert!(std::mem::offset_of!(Observer, b) == 0x148);
    assert!(std::mem::offset_of!(Sampler, 3) == 0x7d0);
    assert!(std::mem::offset_of!(Sampler, 4) == 0x720);
};
