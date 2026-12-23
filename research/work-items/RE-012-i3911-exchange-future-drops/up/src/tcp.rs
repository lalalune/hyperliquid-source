//! Model of the node #115 TCP stream polls (net_utils/src/tcp/{read,write,client}.rs).
use anyhow::{Error, Result, anyhow, bail};
use node115_base::limited_display::LimitedDisplay;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, LazyLock};
use std::time::Instant;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use parking_lot::Mutex;

#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Direction { In, Out }
#[repr(C)]
#[derive(Clone)]
pub struct Traffic { requested: Arc<AtomicU64>, previous: Arc<AtomicU64>, sampled_at: Arc<Mutex<Instant>> }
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
    (Traffic { requested: Arc::default(), previous: Arc::default(), sampled_at: Arc::new(Mutex::new(Instant::now())) },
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
            self.compressed(payload.len(), encoded.len(), crate::lu::elapsed(started));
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
            crate::lu::transfer(operation, wait.unwrap_or(20.0), "tcp_chunk").await??;
        }
        Ok(())
    }
}

#[repr(C)]
pub struct Client { stream: Option<Stream>, description: String, address: SocketAddr }
impl Client {
    pub fn new(address: SocketAddr, description: String) -> Self { Self { stream: None, description, address } }
    #[inline(always)]
    fn disconnected(&self) -> Error {
        Error::msg(format!(
            "{} @@ [self.desc: {:?}]",
            LimitedDisplay(format_args!("TcpClient not connected")),
            LimitedDisplay(&self.description)
        ))
    }
    pub async fn connect(&mut self, seconds: f64) -> Result<()> {
        let address = self.address;
        let stream = crate::lu::connect(Stream::connect(address), seconds, &format!("TcpClient connect {}", self.description)).await??;
        self.stream = Some(stream);
        Ok(())
    }
    pub async fn write(&mut self, payload: &[u8], seconds: f64) -> Result<()> {
        let result = self.write_inner(payload, seconds, false).await;
        if result.is_err() { self.stream = None; }
        result
    }
    async fn write_inner(&mut self, payload: &[u8], seconds: f64, raw: bool) -> Result<()> {
        let Some(stream) = &mut self.stream else { return Err(self.disconnected()); };
        crate::lu::transfer(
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


#[repr(C)]
struct FrameRead<'a> { stream: &'a mut Stream, time_header: bool, desc: &'a str, limit: u64 }
impl FrameRead<'_> {
    async fn read_bytes(self) -> Result<Vec<u8>> {
        let Self { limit, desc, stream, time_header } = self;
        let (payload_len, flag) = if time_header {
            crate::lu::transfer(stream.read_header(), 40.0, "tcp_bytes").await??
        } else {
            stream.read_header().await?
        };
        let len = payload_len as usize;
        if len as u64 > limit { return Err(anyhow!("{} @@ [desc: {:?}] @ [len: {:?}] @ [max_len: {:?}]", LimitedDisplay(format_args!("tcp read bytes over limit")), LimitedDisplay(&desc), LimitedDisplay(&len), LimitedDisplay(&limit))); }
        let decompress = flag == 1;
        let mut body = vec![0; len];
        let mut read = 0usize;
        while read < len {
            let count = (len - read).min(CHUNK_BYTES);
            let chunk = &mut body[read..read.saturating_add(count)];
            crate::lu::transfer(stream.read_exact(chunk), 20.0, "tcp_read_exact").await??;
            read = read.saturating_add(count);
            if read >= CHUNK_BYTES { println!("{}", LimitedDisplay(format_args!("reading bytes for {desc}: {read}/{len}"))); }
        }
        if !decompress { return Ok(body); }
        let started = Instant::now();
        let decoded = lz4_flex::block::decompress_size_prepended(&body)?;
        stream.lz4_in.record(decoded.len(), body.len(), crate::lu::elapsed(started));
        Ok(decoded)
    }
}
use crate::codec::{Decode, Encode, decode, encode};
impl Stream {
    pub async fn write_bincode<E: Encode>(&mut self, value: &E, blocking: bool, description: &str) -> Result<()> {
        let bytes = encode(value, blocking, description);
        self.write_timed(&bytes, ChunkTimeout::DEFAULT).await
    }
    pub fn read_bincode<'a, D: Decode + 'a>(&'a mut self, time_header: bool, description: &'a str, limit: u64, blocking: bool) -> impl Future<Output = Result<D>> + 'a {
        TcpRead(self, time_header).read_bincode(limit, blocking, description)
    }
}
struct TcpRead<'a>(&'a mut Stream, bool);
impl TcpRead<'_> {
    async fn read_bincode<D: Decode>(self, limit: u64, blocking: bool, description: &str) -> Result<D> {
        let bytes = FrameRead { stream: self.0, time_header: self.1, desc: description, limit }.read_bytes().await?;
        decode(&bytes, limit, blocking, description).map_err(|error| anyhow!("TcpRead::bincode err: {error}"))
    }
}
