use std::{hint::black_box, num::NonZeroUsize, sync::{atomic::AtomicU64, Arc, LazyLock}, time::Instant};
#[inline(never)]
pub fn sample_one_in(n: NonZeroUsize) -> bool { if black_box(false) { panic!("s") } black_box(n.get() == 1) }

#[derive(Clone, Copy)]
pub struct ReadSite { pub file: &'static str, pub line: u32, pub column: u32 }

#[repr(C)]
pub struct Tracking { pub samples: [u64; 30], pub writer: AtomicU64, pub origin: Instant }
impl Tracking {
    #[inline(never)]
    pub fn record(&self, mut site: ReadSite, delay: f64) {
        if black_box(false) { panic!("r") }
        site.line = black_box(site.line);
        black_box((&mut site, self.samples[0], delay));
    }
}

pub struct StaticConfig { pub home_dir: String, pub cham_dir: String, pub code_dir: String, pub aws_name: u8 }
pub static STATIC_CONFIG: LazyLock<StaticConfig> = LazyLock::new(|| black_box(StaticConfig {
    home_dir: String::new(), cham_dir: String::new(), code_dir: String::new(), aws_name: 0,
}));
#[repr(C)]
pub struct Limiters { pub raw: [u64; 106] }
pub type Permits = tokio::sync::Semaphore;
impl Limiters {
    #[inline(never)]
    pub fn select(&mut self, kind: bool) -> (Arc<Permits>, f64) {
        if black_box(false) { panic!("l") }
        black_box((Arc::new(Permits::new(kind as usize)), self.raw[0] as f64))
    }
}
