//! Node #115 TCP client connect and write (net_utils/src/tcp). The stream half is the
//! matched model of RE-012-node115-tcp-write-polls.
use anyhow::{Error, Result, anyhow, bail};
use node115_base::limited_display::LimitedDisplay;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, LazyLock};
use std::time::Instant;
use tokio::io::AsyncWriteExt;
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

pub struct Client { address: SocketAddr, stream: Option<Stream>, description: String }
impl Client {
    pub fn new(address: SocketAddr, description: String) -> Self { Self { stream: None, description, address } }
    pub async fn connect(&mut self, seconds: f64) -> Result<()> {
        let address = self.address;
        let stream = lu::connect(Stream::connect(address), seconds, &format!("TcpClient connect {}", self.description)).await??;
        self.stream = Some(stream);
        Ok(())
    }
    pub async fn write(&mut self, payload: &[u8], seconds: f64) -> Result<()> {
        let result = self.write_inner(payload, seconds, false).await;
        self.settle(result)
    }
    pub fn is_connected(&self) -> bool { self.stream.is_some() }
    pub fn disconnect(&mut self) { self.stream = None; }
    /// A failed exchange closes the stream; the result passes through.
    fn settle<T>(&mut self, result: Result<T>) -> Result<T> {
        if result.is_err() { self.disconnect(); }
        result
    }
    pub fn retarget(&mut self, address: SocketAddr) { self.stream = None; self.address = address; }
    #[inline(never)] pub fn close(self) -> SocketAddr { drop(self.stream); self.address }
    async fn write_inner(&mut self, payload: &[u8], seconds: f64, raw: bool) -> Result<()> {
        let Some(stream) = &mut self.stream else { 
            return Err(error(format!(
                "{} @@ [self.desc: {:?}]",
                LimitedDisplay(format_args!("TcpClient not connected")),
                LimitedDisplay(&self.description)
            )));
         };
        lu::transfer(
            async {
                if raw { stream.write_raw(payload).await } else { stream.write_timed(payload, ChunkTimeout::DEFAULT).await }
            },
            seconds,
            &format!("TcpClient write {}", self.description),
        )
        .await?
    }
}
impl Stream {
    pub async fn connect(address: SocketAddr) -> Result<Self> {
        let socket = TcpStream::connect(address).await?;
        let IpAddr::V4(ip) = address.ip() else { bail!("ip not v4"); };
        Ok(Self::new(socket, ip, address.port()))
    }
}
#[inline]
fn error(message: String) -> Error { Error::msg(message) }
