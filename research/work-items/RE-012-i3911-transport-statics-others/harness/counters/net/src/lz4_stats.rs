//! Lz4 registry 0x4785a10, its timing sampler 0x47855c0, its report task 0x4784e90, the task start 0x47833c0 and the stream
//! constructor 0x4784d00.
use crate::{Direction, RegistryKey, traffic_recorder::Traffic};
use base::{liner::{DailyLiner, open_liner}, lu, observer::{Observer, draw}};
use parking_lot::Mutex;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::{collections::HashMap, hint::black_box, net::Ipv4Addr, sync::{Arc, LazyLock}};
/// 0x64fdcb0.
static TASK: LazyLock<()> = LazyLock::new(|| lu::spawn("lz4_stats", true, report(open_liner("tcp_lz4_stats"))));
/// 0x64fdcc0.
static LZ4: LazyLock<Mutex<HashMap<RegistryKey, Compression>>> = LazyLock::new(Default::default);
/// 0x64fdc70.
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
        if !draw(50) {
            return;
        }
        let mut map = TIMINGS.lock();
        let observer = map.entry((self.direction, self.port)).or_insert_with(|| {
            let name = std::fmt::format(format_args!(
                "tcp_lz4/{}_{}", if matches!(self.direction, Direction::Out) { "out" } else { "in" }, self.port));
            let limit = match self.port { 4002 | 4004 => 0.05, _ => 0.001 };
            let mut observer = Observer::new(true, limit, &name);
            observer.weighted = true;
            observer.secondary = Some(0.5);
            observer
        });
        observer.update(1, seconds)
    }
    #[inline(never)]
    fn sample(&self) -> Option<(u64, u64, u64)> {
        let raw = self.raw.swap(0, Relaxed);
        (raw > 0).then(|| (raw, self.encoded.swap(0, Relaxed), self.blocks.swap(0, Relaxed)))
    }
}
struct Sample { raw: u64, blocks: u64, ratio: f64 }
struct Rows(Vec<(RegistryKey, Sample)>);
/// Stand-ins for the two writers 0x476f4a0 and 0x476f710.
#[inline(never)]
fn write_rows(liner: &mut DailyLiner, mut rows: Rows) -> [u32; 3] {
    for (key, row) in &rows.0 { black_box((key, row.raw, row.blocks, row.ratio)); }
    black_box((liner, &mut rows));
    black_box([1, 2, 3])
}
#[inline(never)]
fn write_total(liner: &mut DailyLiner, total: (u64, u64, f64)) -> [u32; 3] {
    black_box((liner, &total));
    black_box([1, 2, 3])
}
fn drain() -> (Vec<(RegistryKey, Sample)>, u64, u64, u64) {
    let mut raw = 0;
    let mut encoded = 0;
    let mut blocks = 0;
    let rows: Vec<_> = LZ4.lock().iter().filter_map(|(k, c)| {
        let s = c.sample()?;
        raw += s.0;
        encoded += s.1;
        blocks += s.2;
        Some((*k, Sample { raw: s.0, blocks: s.2, ratio: s.1 as f64 / s.0 as f64 }))
    }).collect();
    (rows, raw, encoded, blocks)
}
fn report(mut liner: DailyLiner) -> impl Future<Output = ()> + Send {
    async move {
        loop {
            lu::delay(300.0).await;
            let (rows, raw, encoded, blocks) = drain();
            if !rows.is_empty() {
                write_rows(&mut liner, Rows(rows));
            }
            if raw > 0 {
                let ratio = encoded as f64 / raw as f64;
                write_total(&mut liner, (raw, blocks, ratio));
            }
        }
    }
}
#[inline(never)]
pub fn totals() -> u64 { LZ4.lock().values().map(|c| c.raw.load(Relaxed)).sum() }
/// The socket of the stream, 32 bytes; its release is out of line in #115 (0x4783b10).
pub struct Socket([u64; 4]);
impl Drop for Socket {
    #[inline(never)]
    fn drop(&mut self) { black_box(&mut self.0); }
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
