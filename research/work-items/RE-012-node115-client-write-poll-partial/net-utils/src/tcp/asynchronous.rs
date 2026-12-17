//! Node #115 TCP stream polls and per-endpoint accounting (RE-012).
//!
//! A cancelled partial frame leaves the stream between frame boundaries.
//! The caller owns the connection and decides when to discard it.

use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, LazyLock};
use std::time::{Duration, Instant};

use anyhow::Result;
use node115_base::limited_display::LimitedDisplay;
use parking_lot::Mutex;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;

use super::{
    CHUNK_BYTES, Direction, Header, OverLimit, TcpError, admit, compress_prepend_size, deadline,
    decompress_size_prepended,
};

#[cfg(feature = "tcp-reports")]
mod logs;
#[cfg(feature = "tcp-reports")]
pub use logs::enable_reports;
mod reporting;
#[cfg(feature = "tcp-reports")]
#[path = "lz4_stats.rs"]
mod timing;
pub use reporting::{CompressionSample, sample_compression, traffic_report};
#[cfg(feature = "tcp-reports")]
pub use timing::{CompressionTiming, compression_timing};

/// Peer IP, connection context port and direction returned in snapshots.
pub type Key = (Ipv4Addr, u16, Direction);

#[derive(Clone, Copy, Eq)]
#[repr(transparent)]
struct RegistryKey(Key);

// Both probe loops compare port, direction and address in that order
// (0x476f1c4..0x476f1d5 and 0x476f099..0x476f0af).
impl PartialEq for RegistryKey {
    fn eq(&self, other: &Self) -> bool {
        let (ip, port, direction) = self.0;
        let (other_ip, other_port, other_direction) = other.0;
        port == other_port && direction == other_direction && ip == other_ip
    }
}

// Both map lookups reach 0x47675c0. It hashes the direction first,
// even though the direction byte is stored after the port.
impl std::hash::Hash for RegistryKey {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        let (ip, port, direction) = &self.0;
        direction.hash(state);
        ip.hash(state);
        port.hash(state);
    }
}

static TRAFFIC: LazyLock<Mutex<HashMap<RegistryKey, Traffic>>> = LazyLock::new(Default::default);
static LZ4: LazyLock<Mutex<HashMap<RegistryKey, Compression>>> = LazyLock::new(Default::default);

#[repr(C)]
#[derive(Clone)]
struct Traffic {
    requested: Arc<AtomicU64>,
    previous: Arc<AtomicU64>,
    sampled_at: Arc<Mutex<Instant>>,
}

impl Traffic {
    #[cfg_attr(not(feature = "tcp-reports"), inline)]
    fn get(direction: Direction, ip: Ipv4Addr, port: u16) -> Self {
        #[cfg(feature = "tcp-reports")]
        LazyLock::force(&logs::TRAFFIC_TASK);
        TRAFFIC
            .lock()
            .entry(RegistryKey((ip, port, direction)))
            .or_insert_with(|| Self {
                requested: Arc::default(),
                previous: Arc::default(),
                sampled_at: Arc::new(Mutex::new(Instant::now())),
            })
            .clone()
    }

    // 0x47812c0, called by the snapshot iterator under the registry lock.
    fn megabytes_per_second(&self) -> f64 {
        let elapsed = {
            let mut last = self.sampled_at.lock();
            let now = Instant::now();
            let elapsed = now.checked_duration_since(*last);
            *last = now;
            elapsed
        };
        let seconds = elapsed.map_or(0.0, |dt| {
            dt.subsec_nanos() as f64 / 1e9 + dt.as_secs() as f64
        });
        let bytes = self.requested.load(Relaxed);
        let previous = self.previous.load(Relaxed);
        self.previous.store(bytes, Relaxed);
        bytes.saturating_sub(previous) as f64 / seconds / 1_000_000.0
    }
}

/// Sample all directions since the previous snapshot. A sample advances the
/// time and byte baselines even after a counter wraps. Order is unspecified.
pub fn sample_traffic() -> Vec<(Key, f64)> {
    TRAFFIC
        .lock()
        .iter()
        .map(|(&RegistryKey(key), traffic)| (key, traffic.megabytes_per_second()))
        .collect()
}

// 0x4785bf8 copies direction and port before cloning the three Arcs.
#[derive(Clone)]
struct Compression {
    direction: Direction,
    port: u16,
    raw: Arc<AtomicU64>,
    encoded: Arc<AtomicU64>,
    blocks: Arc<AtomicU64>,
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
const _: () = {
    use std::mem::{offset_of, size_of};
    assert!(size_of::<RegistryKey>() == 8);
    assert!(offset_of!(RegistryKey, 0.0) == 0);
    assert!(offset_of!(RegistryKey, 0.1) == 4);
    assert!(offset_of!(RegistryKey, 0.2) == 6);
    assert!(size_of::<Compression>() == 32);
    assert!(offset_of!(Compression, raw) == 0);
    assert!(offset_of!(Compression, encoded) == 8);
    assert!(offset_of!(Compression, blocks) == 16);
    assert!(offset_of!(Compression, port) == 24);
    assert!(offset_of!(Compression, direction) == 26);
};

impl Compression {
    #[cfg_attr(not(feature = "tcp-reports"), inline)]
    fn get(direction: Direction, ip: Ipv4Addr, port: u16) -> Self {
        #[cfg(feature = "tcp-reports")]
        LazyLock::force(&logs::LZ4_TASK);
        LZ4.lock()
            .entry(RegistryKey((ip, port, direction)))
            .or_insert_with(|| Self {
                raw: Arc::default(),
                encoded: Arc::default(),
                blocks: Arc::default(),
                port,
                direction,
            })
            .clone()
    }

    fn record(&self, raw: usize, encoded: usize, #[cfg(feature = "tcp-reports")] seconds: f64) {
        self.add_counts(raw, encoded);
        // 0x47855f7 advances the RNG only after all three increments.
        #[cfg(feature = "tcp-reports")]
        timing::observe(self, seconds, crate::ip_semaphore::sample_one_in);
    }

    fn add_counts(&self, raw: usize, encoded: usize) {
        self.raw.fetch_add(raw as u64, Relaxed);
        self.encoded.fetch_add(encoded as u64, Relaxed);
        self.blocks.fetch_add(1, Relaxed);
    }
}

/// Individual atomic totals. The TCP header contributes to requested bytes,
/// but only LZ4 bodies contribute to the compression counters. Sampling
/// compression resets those three totals and leaves requested bytes intact.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Totals {
    pub requested: u64,
    pub raw: u64,
    pub encoded: u64,
    pub blocks: u64,
}

/// The field order follows the constructor at 0x4784d00. For a Tokio TCP
/// stream the two traffic handles begin at +0x60/+0x78 and the port at +0x90.
pub struct Stream<S = TcpStream> {
    inner: S,
    traffic_in: Traffic,
    traffic_out: Traffic,
    lz4_in: Compression,
    port: u16,
    lz4_out: Compression,
}

// The capture uses a release build. Debug mio adds a selector ID to IoSource.
#[cfg(all(target_os = "linux", target_arch = "x86_64", not(debug_assertions)))]
const _: () = {
    use std::mem::{offset_of, size_of};
    assert!(size_of::<Stream>() == 0x98);
    assert!(offset_of!(Stream, inner) == 0);
    assert!(offset_of!(Stream, lz4_in) == 0x20);
    assert!(offset_of!(Stream, lz4_out) == 0x40);
    assert!(offset_of!(Stream, traffic_in) == 0x60);
    assert!(offset_of!(Stream, traffic_out) == 0x78);
    assert!(offset_of!(Stream, port) == 0x90);
};

impl<S> Stream<S> {
    /// Supply the destination port for a dialled connection and the requested
    /// bind port for the selected listener path. The IP is the peer's in both.
    pub fn new(inner: S, ip: Ipv4Addr, port: u16) -> Self {
        Self {
            traffic_in: Traffic::get(Direction::In, ip, port),
            traffic_out: Traffic::get(Direction::Out, ip, port),
            lz4_in: Compression::get(Direction::In, ip, port),
            port,
            lz4_out: Compression::get(Direction::Out, ip, port),
            inner,
        }
    }

    pub fn totals(&self, direction: Direction) -> Totals {
        let (traffic, lz4) = match direction {
            Direction::In => (&self.traffic_in, &self.lz4_in),
            Direction::Out => (&self.traffic_out, &self.lz4_out),
        };
        Totals {
            requested: traffic.requested.load(Relaxed),
            raw: lz4.raw.load(Relaxed),
            encoded: lz4.encoded.load(Relaxed),
            blocks: lz4.blocks.load(Relaxed),
        }
    }
}

impl Stream<TcpStream> {
    pub fn peer_addr(&self) -> Result<SocketAddr> {
        Ok(self.inner.peer_addr()?)
    }
}

// The call through 0x64e7790 at 0x5ab57d5 already returns the
// transport Result. Conversion of codec errors is outside the poll.
#[inline(never)]
fn decode_block(body: &[u8], limit: u64) -> Result<Vec<u8>> {
    Ok(decompress_size_prepended(body, limit)?)
}

impl<S: AsyncRead + Unpin> Stream<S> {
    /// 0x5ab3a50 charges the requested span once, before polling the socket.
    pub async fn read_exact(&mut self, bytes: &mut [u8]) -> Result<usize> {
        self.traffic_in
            .requested
            .fetch_add(bytes.len() as u64, Relaxed);
        Ok(self.inner.read_exact(bytes).await?)
    }

    /// 0x2b780d0 returns the raw marker even when it is neither zero nor one.
    pub async fn read_header(&mut self) -> Result<(u32, u8)> {
        let mut header = [0; 5];
        self.read_exact(&mut header).await?;
        let length = u32::from_be_bytes(header[..4].try_into().unwrap());
        Ok((length, header[4]))
    }

    /// Read without a connection description or a critical alert handler.
    pub fn read_frame(
        &mut self,
        limit: u64,
        time_header: bool,
    ) -> impl Future<Output = Result<Vec<u8>>> + '_ {
        TcpRead(self, time_header).read_bytes(limit, "")
    }

}

pub(super) struct TcpRead<'a, S>(pub(super) &'a mut Stream<S>, pub(super) bool);

#[inline(always)]
fn add(x: usize, a: usize) -> usize {
    let s = x.wrapping_add(a);
    if s >= a { s } else { x.saturating_add(a) }
}

static PROGRAM: LazyLock<String> = LazyLock::new(|| {
    let Ok(path) = std::env::current_exe() else {
        return String::new();
    };
    path.file_name()
        .and_then(|name| name.to_str())
        .unwrap_or_default()
        .to_owned()
});

fn program() -> &'static str {
    PROGRAM.as_str()
}

fn now() -> chrono::format::DelayedFormat<chrono::format::StrftimeItems<'static>> {
    chrono::Utc::now().naive_utc().format("%Y-%m-%dT%H:%M:%S%.3fZ")
}

fn elapsed(start: Instant, end: Instant) -> f64 {
    let seconds = end
        .checked_duration_since(start)
        .map_or(0.0, |d| d.as_secs_f64());
    if seconds.is_finite() { seconds } else { 0.0 }
}

impl<S: AsyncRead + Unpin> TcpRead<'_, S> {
    pub(super) async fn read_bytes(self, limit: u64, desc: &str) -> Result<Vec<u8>> {
        let Self(stream, time_header) = self;
        let (len, flag) = if time_header {
            deadline::transfer(stream.read_header(), 40.0, "tcp_bytes").await??
        } else {
            stream.read_header().await?
        };
        let len = len as usize;
        if len as u64 > limit {
            critical::report(
                Default::default(),
                format_args!(
                    "{} @@ [desc: {:?}] @ [len: {:?}] @ [max_len: {:?}]",
                    LimitedDisplay(format_args!("tcp read bytes over limit")),
                    LimitedDisplay(&desc),
                    LimitedDisplay(&len),
                    LimitedDisplay(&limit)
                ),
            );
            return Err(anyhow::Error::msg(format!(
                "{} @@ [len: {:?}] @ [max_len: {:?}]",
                LimitedDisplay(format_args!("tcp::read_bytes over limit")),
                LimitedDisplay(&len),
                LimitedDisplay(&limit)
            )));
        }
        let decompress = flag == 1;
        let mut body = vec![0; len];
        let mut read = 0usize;
        while read < len {
            let count = (len - read).min(CHUNK_BYTES as usize);
            deadline::transfer(stream.read_exact(&mut body[read..add(read, count)]), 20.0, "tcp_read_exact").await??;
            read = add(count, read);
            if read >= CHUNK_BYTES as usize {
                println!(
                    "{} WARN >>> {} @@ {}\n",
                    now(),
                    program(),
                    LimitedDisplay(format_args!("reading bytes for {desc}: {read}/{len}"))
                );
            }
        }
        let out = if decompress {
            let started = Instant::now();
            let decoded = decode_block(&body, limit)?;
            stream
                .lz4_in
                .record(decoded.len(), body.len(), elapsed(started, Instant::now()));
            decoded
        } else {
            body
        };
        Ok(out)
    }
}

// At 0x2b7a18b a clear selector accompanies an initialized value
// of 60.0. The same pair is copied through the suspended writer.
#[repr(u64)]
#[derive(Clone, Copy)]
enum Delay {
    Default,
    Explicit,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub(super) struct ChunkTimeout {
    delay: Delay,
    seconds: f64,
}

impl ChunkTimeout {
    pub(super) const DEFAULT: Self = Self {
        delay: Delay::Default,
        seconds: 60.0,
    };

    // write_timed owns both words, even for the inactive selector.
    // The inner writer only needs the optional override.
    fn explicit(self) -> Option<f64> {
        match self.delay {
            Delay::Default => None,
            Delay::Explicit => Some(self.seconds),
        }
    }
}

impl<S: AsyncWrite + Unpin> Stream<S> {
    async fn write_chunk(&mut self, chunk: &[u8]) -> Result<()> {
        self.traffic_out
            .requested
            .fetch_add(chunk.len() as u64, Relaxed);
        self.inner.write_all(chunk).await?;
        self.inner.flush().await?;
        Ok(())
    }

    /// Supply a per-chunk duration. The wire writer at 0x5ab6ce0
    /// carries the optional deadline in floating-point seconds.
    pub fn write_frame<'a>(
        &'a mut self,
        payload: &'a [u8],
        wait: Option<Duration>,
    ) -> impl Future<Output = Result<()>> + 'a {
        let timeout = match wait {
            Some(d) => ChunkTimeout {
                delay: Delay::Explicit,
                seconds: d.as_secs_f64(),
            },
            None => ChunkTimeout::DEFAULT,
        };
        self.write_timed(payload, timeout)
    }

    pub(super) async fn write_timed(&mut self, payload: &[u8], wait: ChunkTimeout) -> Result<()> {
        // 0x5ab6d0e..38 combines both port exclusions with the size
        // predicate before constructing the suspended write.
        let compress = (payload.len() > 1024) & (self.port != 3998) & (self.port != 3999);
        self.write_body(payload, compress, wait.explicit()).await
    }

    #[cfg(feature = "tcp-client")]
    pub(super) async fn write_raw(&mut self, payload: &[u8]) -> Result<()> {
        // 0x5ab3471 initializes the tag alone. The following stores
        // start at +0x10, skipping the inactive f64 at +0x08.
        self.write_body(payload, false, None).await
    }

    async fn write_body(
        &mut self,
        payload: &[u8],
        compress: bool,
        wait: Option<f64>,
    ) -> Result<()> {
        use std::borrow::Cow;
        // The conditional drop at 0x5a595c1 releases the compressed
        // buffer after the wire buffer. Raw bytes stay borrowed.
        let body = if compress {
            #[cfg(feature = "tcp-reports")]
            let started = Instant::now();
            let mut encoded = compress_prepend_size(payload).map_err(TcpError::Lz4)?;
            encoded.shrink_to_fit();
            self.lz4_out.record(
                payload.len(),
                encoded.len(),
                #[cfg(feature = "tcp-reports")]
                elapsed(started, Instant::now()),
            );
            Cow::Owned(encoded)
        } else {
            Cow::Borrowed(payload)
        };
        let n = u32::try_from(body.len())?;
        let mut wire = Vec::with_capacity(body.len() + 5);
        wire.extend_from_slice(&n.to_be_bytes());
        wire.push(u8::from(compress));
        wire.extend_from_slice(&body);
        let chunks = wire.chunks(CHUNK_BYTES as usize);
        // Count and ordinal are borrowed by the chunk future (0x5ab6aaf).
        // There is no observed retry on either timeout or I/O error.
        let count = chunks.len();
        for (index, chunk) in chunks.enumerate() {
            let operation = async {
                debug_assert!(index < count);
                self.write_chunk(chunk).await
            };
            deadline::transfer(operation, wait.unwrap_or(20.0), "tcp_chunk").await??;
        }
        Ok(())
    }
}

// The raw and typed readers share the same frame poll at 0x2b788e0.
// Neither convenience method forwards alerts to the node-wide service.
pub(super) fn ignore_alert(_: std::fmt::Arguments<'_>) {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_explicit_chunk_seconds_override_the_default() {
        let automatic = ChunkTimeout::DEFAULT;
        assert_eq!(automatic.seconds, 60.0);
        assert_eq!(automatic.explicit(), None);
        for seconds in [0.0, 0.125, 20.0, 60.0] {
            let wait = ChunkTimeout {
                delay: Delay::Explicit,
                seconds,
            };
            assert_eq!(wait.explicit(), Some(seconds));
        }
    }

    #[test]
    fn registry_hash_writes_direction_then_address_then_port() {
        use std::hash::{Hash, Hasher};

        #[derive(Default)]
        struct Writes(Vec<Vec<u8>>);

        impl Hasher for Writes {
            fn write(&mut self, bytes: &[u8]) {
                self.0.push(bytes.to_vec());
            }

            fn finish(&self) -> u64 {
                unreachable!()
            }
        }

        let ip = Ipv4Addr::new(192, 0, 2, 20);
        for (direction, tag) in [(Direction::In, 0), (Direction::Out, 1)] {
            for (port, bytes) in [(0, [0, 0]), (4002, [0xa2, 0x0f]), (u16::MAX, [255, 255])] {
                let key = RegistryKey((ip, port, direction));
                let mut writes = Writes::default();
                key.hash(&mut writes);
                // Three calls at 0x4767628, 0x4767640 and 0x476765b on x86-64.
                assert_eq!(
                    writes.0,
                    [
                        vec![tag, 0, 0, 0, 0, 0, 0, 0],
                        vec![192, 0, 2, 20],
                        bytes.to_vec(),
                    ]
                );
            }
        }
    }

    #[test]
    fn registry_growth_keeps_address_port_and_direction_distinct() {
        let mut map = HashMap::new();
        for host in 1..=64 {
            for port in [0, 4002, u16::MAX] {
                for direction in [Direction::Out, Direction::In] {
                    let ip = Ipv4Addr::new(192, 0, 2, host);
                    let key = RegistryKey((ip, port, direction));
                    assert!(map.insert(key, (direction, port, host)).is_none());
                }
            }
        }
        assert_eq!(map.len(), 384);
        for (&RegistryKey((ip, port, direction)), &value) in &map {
            assert_eq!(value, (direction, port, ip.octets()[3]));
            assert_eq!(map[&RegistryKey((ip, port, direction))], value);
        }
    }

    #[test]
    fn snapshot_advances_baseline_even_when_the_count_moves_backwards() {
        let traffic = Traffic {
            requested: Arc::new(AtomicU64::new(123)),
            previous: Arc::new(AtomicU64::new(u64::MAX)),
            sampled_at: Arc::new(Mutex::new(Instant::now() - Duration::from_secs(2))),
        };
        assert_eq!(traffic.megabytes_per_second(), 0.0);
        assert_eq!(traffic.previous.load(Relaxed), 123);
        *traffic.sampled_at.lock() = Instant::now() - Duration::from_secs(2);
        traffic.requested.fetch_add(1_000_000, Relaxed);
        let rate = traffic.megabytes_per_second();
        assert!(rate > 0.0 && rate <= 0.5);
        assert_eq!(traffic.previous.load(Relaxed), 1_000_123);
    }
}

pub mod roots {
    //! Roots that keep one poll instance in this crate. Pick one with a feature:
    //! two instances in one build share the deadline bodies and outline them.
    use super::*;
    use std::hint::black_box;
    type Roots = (*const (), *const ());
    fn roots<F: Future>(_: &F) -> Roots {
        (F::poll as *const (), std::ptr::drop_in_place::<F> as *const ())
    }
    #[cfg(not(any(feature = "roots-connect", feature = "roots-write")))]
    #[inline(never)]
    pub fn frame(stream: &mut Stream, timed: bool, desc: &str, limit: u64) -> Roots {
        roots(&TcpRead(stream, timed).read_bytes(limit, desc))
    }
    #[cfg(feature = "roots-connect")]
    async fn peer(address: std::net::SocketAddr) -> Option<std::net::SocketAddr> {
        Stream::connect(address).await.ok()?.peer_addr().ok()
    }
    /// The connector `0x5ab3b90` has other callers in the node, so it stays out of line.
    #[cfg(feature = "roots-connect")]
    pub fn dial(address: std::net::SocketAddr) -> Roots {
        roots(&peer(address))
    }
    #[cfg(feature = "roots-connect")]
    pub fn dial2(address: std::net::SocketAddr) -> Roots {
        roots(&Stream::connect(address))
    }
    #[cfg(feature = "roots-connect")]
    pub fn connect(client: &mut crate::tcp::client::Client, seconds: f64) -> Roots {
        roots(&client.connect(seconds))
    }
    #[cfg(feature = "roots-write")]
    pub fn write(client: &mut crate::tcp::client::Client, payload: &[u8], seconds: f64) -> Roots {
        roots(&client.write(payload, seconds))
    }
    #[cfg(feature = "roots-wframe")]
    pub fn wframe(stream: &mut Stream, payload: &[u8]) -> Roots {
        roots(&stream.write_frame(payload, None))
    }
    #[cfg(feature = "roots-wconnect")]
    pub fn wconnect(client: &mut crate::tcp::client::Client, seconds: f64) -> Roots {
        roots(&client.connect(seconds))
    }
    #[inline(never)]
    pub fn other(n: u64, m: u64) -> anyhow::Error {
        anyhow::anyhow!("other {n}: {m}")
    }
    #[inline(never)]
    pub fn keep() {
        #[cfg(not(any(feature = "roots-connect", feature = "roots-write")))]
        black_box((frame as *const (), other as *const ()));
        #[cfg(feature = "roots-write")]
        black_box((write as *const (), other as *const ()));
        #[cfg(feature = "roots-wframe")]
        black_box(wframe as *const ());
        #[cfg(feature = "roots-wconnect")]
        black_box(wconnect as *const ());
        #[cfg(feature = "roots-connect")]
        black_box((dial as *const (), dial2 as *const (), connect as *const (), other as *const ()));
    }
}
