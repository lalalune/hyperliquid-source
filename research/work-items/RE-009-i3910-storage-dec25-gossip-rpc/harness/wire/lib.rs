//! Node #115 TCP frame reader (net_utils/src/tcp). The stream half is the matched model of
//! RE-012-node115-tcp-write-polls.
use anyhow::{Error, Result, bail};
use node115_base::limited_display::LimitedDisplay;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, LazyLock};
use std::time::Instant;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Direction { In, Out }
#[repr(C)]
#[derive(Clone)]
pub struct Traffic { requested: Arc<AtomicU64>, previous: Arc<AtomicU64>, sampled_at: Arc<AtomicU64> }
#[derive(Clone)]
pub struct Compression { direction: Direction, port: u16, raw: Arc<AtomicU64>, encoded: Arc<AtomicU64>, blocks: Arc<AtomicU64> }
impl Compression {
    #[inline(never)]
    pub fn record(&self, raw: usize, encoded: usize, seconds: f64) {
        self.raw.fetch_add(raw as u64, Relaxed);
        self.encoded.fetch_add(encoded as u64, Relaxed);
        self.blocks.fetch_add(1, Relaxed);
        std::hint::black_box((seconds, self.direction, self.port));
    }
}
#[inline(never)]
pub fn counters(direction: Direction, ip: Ipv4Addr, port: u16) -> (Traffic, Compression) {
    std::hint::black_box(ip);
    (Traffic { requested: Arc::default(), previous: Arc::default(), sampled_at: Arc::default() },
     Compression { direction, port, raw: Arc::default(), encoded: Arc::default(), blocks: Arc::default() })
}
pub struct Stream { inner: TcpStream, traffic_in: Traffic, traffic_out: Traffic, lz4_in: Compression, port: u16, lz4_out: Compression }
impl Stream {
    #[inline(never)]
    pub fn new(inner: TcpStream, ip: Ipv4Addr, port: u16) -> Self {
        let (traffic_in, lz4_in) = counters(Direction::In, ip, port);
        let (traffic_out, lz4_out) = counters(Direction::Out, ip, port);
        Self { traffic_in, traffic_out, lz4_in, port, lz4_out, inner }
    }
}

pub const CHUNK_BYTES: usize = 4_000_000;

#[repr(u64)]
#[derive(Clone, Copy)]
enum Delay { Default, Explicit }
#[repr(C)]
#[derive(Clone, Copy)]
pub struct ChunkTimeout { delay: Delay, seconds: f64 }
impl ChunkTimeout {
    pub const DEFAULT: Self = Self { delay: Delay::Default, seconds: 60.0 };
    pub fn of(seconds: f64) -> Self { Self { delay: Delay::Explicit, seconds } }
    fn explicit(self) -> Option<f64> {
        match self.delay { Delay::Default => None, Delay::Explicit => Some(self.seconds) }
    }
}

impl Stream {
    #[inline] fn compressed(&self, raw: usize, encoded: usize, seconds: f64) { self.lz4_out.record(raw, encoded, seconds); }
    async fn write_chunk(&mut self, chunk: &[u8]) -> Result<()> {
        self.traffic_out.requested.fetch_add(chunk.len() as u64, Relaxed);
        self.inner.write_all(chunk).await?;
        self.inner.flush().await?;
        Ok(())
    }
    pub async fn write_timed(&mut self, payload: &[u8], wait: ChunkTimeout) -> Result<()> {
        let compress = (payload.len() > 1024) & (self.port != 3998) & (self.port != 3999);
        self.write_body(payload, wait.explicit(), compress).await
    }
    pub async fn write_raw(&mut self, payload: &[u8]) -> Result<()> {
        self.write_body(payload, None, false).await
    }
    async fn write_body(&mut self, payload: &[u8], wait: Option<f64>, compress: bool) -> Result<()> {
        use std::borrow::Cow;
        let (body, flag) = if compress {
            let started = Instant::now();
            let encoded = lz4_flex::block::compress_prepend_size(payload);
            self.compressed(payload.len(), encoded.len(), lu::elapsed(started));
            (Cow::Owned(encoded), 1u8)
        } else {
            (Cow::Borrowed(payload), 0u8)
        };
        let n = u32::try_from(body.len())?;
        let mut wire = Vec::with_capacity(body.len() + 5);
        wire.extend_from_slice(&n.to_be_bytes());
        wire.push(flag);
        wire.extend_from_slice(&body);
        let chunks = wire.chunks(CHUNK_BYTES);
        let count = chunks.len();
        for (index, chunk) in chunks.enumerate() {
            let operation = async {
                self.write_chunk(chunk).await?;
                debug_assert!(index < count);
                anyhow::Ok(())
            };
            lu::transfer(operation, wait.unwrap_or(20.0), "tcp_chunk").await??;
        }
        Ok(())
    }
}

impl Stream {
    pub fn peer_addr(&self) -> Result<SocketAddr> { Ok(self.inner.peer_addr()?) }
    pub async fn connect(address: SocketAddr) -> Result<Self> {
        let socket = TcpStream::connect(address).await?;
        let IpAddr::V4(ip) = address.ip() else { bail!("ip not v4"); };
        Ok(Self::new(socket, ip, address.port()))
    }
}
#[inline(never)]
fn decode_block(body: &[u8], limit: u64) -> Result<Vec<u8>> { std::hint::black_box(limit); Ok(lz4_flex::block::decompress_size_prepended(body)?) }
impl Stream {
    pub async fn read_exact(&mut self, bytes: &mut [u8]) -> Result<usize> {
        self.traffic_in.requested.fetch_add(bytes.len() as u64, Relaxed);
        Ok(self.inner.read_exact(bytes).await?)
    }
    pub async fn read_header(&mut self) -> Result<(u32, u8)> {
        let mut header = [0; 5];
        self.read_exact(&mut header).await?;
        let length = u32::from_be_bytes(header[..4].try_into().unwrap());
        Ok((length, header[4]))
    }
}
#[inline(always)]
fn add(x: usize, a: usize) -> usize { let s = x.wrapping_add(a); if s >= a { s } else { x.saturating_add(a) } }
static PROGRAM: LazyLock<String> = LazyLock::new(|| {
    let Ok(path) = std::env::current_exe() else { return String::new(); };
    path.file_name().and_then(|name| name.to_str()).unwrap_or_default().to_owned()
});
fn program() -> &'static str { PROGRAM.as_str() }
fn now() -> chrono::format::DelayedFormat<chrono::format::StrftimeItems<'static>> { chrono::Utc::now().naive_utc().format("%Y-%m-%dT%H:%M:%S%.3fZ") }
pub struct TcpRead<'a>(pub &'a mut Stream, pub bool);
impl TcpRead<'_> {
    pub async fn read_bytes(self, limit: u64, desc: &str) -> Result<Vec<u8>> {
        let Self(stream, time_header) = self;
        let (len, flag) = if time_header {
            lu::transfer(stream.read_header(), 40.0, "tcp_bytes").await??
        } else {
            stream.read_header().await?
        };
        let len = len as usize;
        // The check is one expression with `?`, as an ensure macro expands. As a plain `if` with
        // `return Err(..)` LLVM copies the final unwind steps twice more (6,104 B).
        (if len as u64 > limit {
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
            Err(Error::msg(format!(
                "{} @@ [len: {:?}] @ [max_len: {:?}]",
                LimitedDisplay(format_args!("tcp::read_bytes over limit")),
                LimitedDisplay(&len),
                LimitedDisplay(&limit)
            )))
        } else {
            Ok(())
        })?;
        let decompress = flag == 1;
        let mut body = vec![0; len];
        let mut read = 0usize;
        while read < len {
            let count = (len - read).min(CHUNK_BYTES);
            lu::transfer(stream.read_exact(&mut body[read..add(read, count)]), 20.0, "tcp_read_exact").await??;
            read = add(count, read);
            if read >= CHUNK_BYTES {
                println!("{} WARN >>> {} @@ {}\n", now(), program(), LimitedDisplay(format_args!("reading bytes for {desc}: {read}/{len}")));
            }
        }
        let out = if decompress {
            let started = Instant::now();
            let decoded = decode_block(&body, limit)?;
            stream.lz4_in.record(decoded.len(), body.len(), lu::elapsed(started));
            decoded
        } else {
            body
        };
        Ok(out)
    }
}

use codec::{Decode, DecodeError, Encode};
/// Stand-in for the timed decode (0x5860bb0). Only its arguments and its result are modelled; the
/// repeated clock reads keep it above the inline threshold, and without `inline(never)` it stays private to the caller's crate.
pub fn decode<D: Decode>(bytes: &[u8], limit: u64, blocking: bool, desc: &str) -> Result<D, DecodeError> {
    let mut start = Instant::now();
    let value = D::decode(bytes, limit);
    for _ in 0..std::hint::black_box(3) {
        std::hint::black_box((start.elapsed(), blocking, desc));
        start = Instant::now();
        std::hint::black_box((start.elapsed(), limit, bytes));
        start = Instant::now();
        std::hint::black_box((start.elapsed(), limit, bytes));
    }
    value
}
#[inline(never)]
fn decode_failed(error: DecodeError) -> Error { anyhow::anyhow!("TcpRead::bincode err: {error}") }
pub fn decode_error(error: DecodeError) -> Error { decode_failed(error) }
impl TcpRead<'_> {
    pub async fn read_bincode<D: Decode>(self, limit: u64, blocking: bool, desc: &str) -> Result<D> {
        let bytes = self.read_bytes(limit, desc).await?;
        decode(&bytes, limit, blocking, desc).map_err(decode_error)
    }
}
/// Stand-in for the timed encode (0x58616b0), in the same way as `decode`.
pub fn encode<T: Encode>(value: &T, blocking: bool, desc: &str) -> Vec<u8> {
    let mut start = Instant::now();
    let bytes = value.encode();
    for _ in 0..std::hint::black_box(3) {
        std::hint::black_box((start.elapsed(), blocking, desc));
        start = Instant::now();
        std::hint::black_box((start.elapsed(), blocking));
    }
    bytes.unwrap_or_default()
}
pub struct TcpWrite<'a>(pub &'a mut Stream);
impl TcpWrite<'_> {
    pub async fn write_bincode<T: Encode>(self, value: &T, blocking: bool, desc: &str) -> Result<()> {
        let bytes = encode(value, blocking, desc);
        self.0.write_timed(&bytes, ChunkTimeout::DEFAULT).await
    }
}
