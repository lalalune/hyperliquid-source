//! Lz4 registry 0x4785a10, its timing sampler 0x47855c0 and the stream constructor 0x4784d00.
use crate::{traffic::Traffic, Direction, RegistryKey};
use parking_lot::Mutex;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::{collections::HashMap, net::Ipv4Addr, panic::Location, sync::{Arc, LazyLock}};
/// Rolling observer, 608 bytes; only the three fields that the sampler writes are named.
#[repr(C)]
pub struct Observer { secondary: Option<f64>, body: [u8; 588], weighted: bool, mode: bool }
unsafe extern "Rust" {
    fn report_lz4();
    fn close(s: &mut [u64; 4]);
    fn draw(n: usize) -> bool;
    fn create(mode: bool, threshold: f64, name: &str) -> Observer;
    fn update(o: &mut Observer, n: u64, seconds: f64, site: &Location);
}
static TASK: LazyLock<()> = LazyLock::new(|| unsafe { report_lz4() });
static LZ4: LazyLock<Mutex<HashMap<RegistryKey, Compression>>> = LazyLock::new(Default::default);
static TIMINGS: LazyLock<Mutex<HashMap<(Direction, u16), Observer>>> = LazyLock::new(Default::default);
#[derive(Clone)]
pub struct Compression { direction: Direction, port: u16, raw: Arc<AtomicU64>, encoded: Arc<AtomicU64>, blocks: Arc<AtomicU64> }
impl Compression {
    fn get(direction: Direction, ip: Ipv4Addr, port: u16) -> Self {
        LazyLock::force(&TASK);
        LZ4.lock().entry(RegistryKey((ip, port, direction))).or_insert_with(|| Self {
            raw: Arc::default(), encoded: Arc::default(), blocks: Arc::default(), port, direction,
        }).clone()
    }
    pub fn record(&self, raw: u64, encoded: u64, seconds: f64) {
        self.raw.fetch_add(raw, Relaxed);
        self.encoded.fetch_add(encoded, Relaxed);
        self.blocks.fetch_add(1, Relaxed);
        if !unsafe { draw(50) } {
            return;
        }
        let mut map = TIMINGS.lock();
        let observer = map.entry((self.direction, self.port)).or_insert_with(|| {
            let name = format!("tcp_lz4/{}_{}", if matches!(self.direction, Direction::Out) { "out" } else { "in" }, self.port);
            let limit = match self.port { 4002 | 4004 => 0.05, _ => 0.001 };
            let mut observer = unsafe { create(true, limit, &name) };
            observer.weighted = true;
            observer.secondary = Some(0.5);
            observer
        });
        unsafe { update(observer, 1, seconds, Location::caller()) }
    }
}
#[inline(never)]
pub fn totals() -> u64 { LZ4.lock().values().map(|c| c.raw.load(Relaxed)).sum() }
/// The socket of the stream, 32 bytes; its release is out of line in #115 (0x4783b10).
pub struct Socket([u64; 4]);
impl Drop for Socket {
    fn drop(&mut self) {
        unsafe { close(&mut self.0) }
    }
}
pub struct Stream { inner: Socket, traffic_in: Traffic, traffic_out: Traffic, lz4_in: Compression, port: u16, lz4_out: Compression }
impl Stream {
    pub fn new(inner: Socket, ip: Ipv4Addr, port: u16) -> Self {
        Self {
            traffic_in: Traffic::get(Direction::In, ip, port),
            traffic_out: Traffic::get(Direction::Out, ip, port),
            lz4_in: Compression::get(Direction::In, ip, port),
            port,
            lz4_out: Compression::get(Direction::Out, ip, port),
            inner,
        }
    }
}
