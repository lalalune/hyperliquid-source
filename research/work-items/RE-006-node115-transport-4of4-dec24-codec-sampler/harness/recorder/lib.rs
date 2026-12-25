//! Source of sampler-placement (RE-012-node115-lz4-timing), unchanged but for the allocator, which is in the program.
//! #115 codec recorder. Opaque observer payload and external Rust ABI boundaries.
use parking_lot::Mutex;
use std::{
    collections::HashMap,
    panic::Location,
    sync::{
        Arc, LazyLock,
        atomic::{AtomicU64, Ordering},
    },
};
#[repr(C)]
pub struct Meter {
    raw: Arc<AtomicU64>,
    encoded: Arc<AtomicU64>,
    blocks: Arc<AtomicU64>,
    port: u16,
    out: Direction,
}
pub type Key = (Direction, u16);
#[repr(C)]
struct Observer {
    secondary: Option<f64>,
    body: [u8; 588],
    weighted: bool,
    mode: bool,
}
static MAP: LazyLock<Mutex<HashMap<Key, Observer>>> = LazyLock::new(Default::default);
unsafe extern "Rust" {
    fn draw(n: usize) -> bool;
    fn create(mode: bool, threshold: f64, name: &str) -> Observer;
    fn update(o: &mut Observer, n: u64, seconds: f64, site: &Location);
}
#[unsafe(no_mangle)]
pub fn sample(m: &Meter, raw: u64, encoded: u64, seconds: f64) {
    m.raw.fetch_add(raw, Ordering::Relaxed);
    m.encoded.fetch_add(encoded, Ordering::Relaxed);
    m.blocks.fetch_add(1, Ordering::Relaxed);
    if !unsafe { draw(50) } {
        return;
    }
    let mut map = MAP.lock();
    let o = map.entry((m.out, m.port)).or_insert_with(|| {
        let name = std::fmt::format(format_args!(
            "tcp_lz4/{}_{}",
            if matches!(m.out, Direction::Out) {
                "out"
            } else {
                "in"
            },
            m.port
        ));
        let mut o = unsafe {
            create(
                true,
                match m.port {
                    4002 | 4004 => 0.05,
                    _ => 0.001,
                },
                &name,
            )
        };
        o.weighted = true;
        o.secondary = Some(0.5);
        o
    });
    unsafe { update(o, 1, seconds, Location::caller()) }
}
#[derive(Hash, Eq, PartialEq, Copy, Clone)]
pub enum Direction {
    In,
    Out,
}
use std::hash::{BuildHasher, RandomState};
#[unsafe(no_mangle)]
// Retain the reference ABI used by both entry and growth.
pub static HASH: fn(&RandomState, &'static Key) -> u64 = RandomState::hash_one::<&Key>;

/// Roots for the program; never executed.
pub fn keep() {
    std::hint::black_box(sample as *const ());
    std::hint::black_box(&HASH);
}
