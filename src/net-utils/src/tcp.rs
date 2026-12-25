//! TCP 5-byte framed transport, LZ4 stats, traffic recorder, `TcpClient`, and
//! `TcpListener` matching node #115 `net_utils/src/tcp/*`.

use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener as StdTcpListener, TcpStream as StdTcpStream};
use std::time::{Duration, Instant};

use bincode_fork::{Decode, DecodeError, Encode, EncodeError, decode_from_slice, encode_to_vec, standard};
use node115_tcp_frame_plan::{CHUNK_BYTES, Header, OverLimit, admit, decode_header, next_chunk};

use crate::lz4::{Lz4Error, compress_prepend_size, decompress_size_prepended};

#[cfg(feature = "async-tcp")]
pub mod admission;
#[cfg(feature = "async-tcp")]
pub mod asynchronous;
#[cfg(feature = "tcp-client")]
pub mod ask_peer;
#[cfg(feature = "peer-response")]
pub mod peer_response;
#[cfg(feature = "async-tcp")]
mod deadline;
#[cfg(feature = "tcp-client")]
pub mod client;
#[cfg(feature = "async-tcp")]
pub mod connection;
#[cfg(feature = "async-tcp")]
pub mod incoming;
#[cfg(feature = "async-tcp")]
pub mod listener;
#[cfg(all(feature = "tcp-client", feature = "channels"))]
pub mod outbound;
#[cfg(feature = "peer-stream")]
pub mod peer;
#[cfg(feature = "async-tcp")]
mod typed;
#[cfg(feature = "async-tcp")]
mod write;

/// Socket timeout for the synchronous adapter. The async greeting stores
/// 60.0 in an inactive field at 0x2b7a193. Its chunk timer uses 20 seconds.
pub const DEFAULT_WRITE_TIMEOUT_SECS: f64 = 60.0;

/// Observed LZ4 stats reporting window in `net_utils/src/tcp/lz4_stats.rs`
/// (`0x478540b -> .rodata 0x458f40` => `300.0` seconds).
pub const LZ4_STATS_WINDOW_SECS: f64 = 300.0;

/// Legacy name for the 0.5 stored at +8 of the timing record (0x47857c0).
/// The sampled input at 0x47858c4 is elapsed seconds. The captured path
/// does not establish a warning threshold on the compression ratio.
pub const LZ4_STATS_RATIO_WARN_THRESHOLD: f64 = 0.5;

/// Observed traffic recorder reporting window in `net_utils/src/tcp/traffic_recorder.rs`
/// (`0x4781d3a -> .rodata 0x458cd8` => `30.0` seconds).
pub const TRAFFIC_RECORDER_WINDOW_SECS: f64 = 30.0;

/// Observed `TcpListener` accept error retry sleep in `net_utils/src/tcp/tcp_listener.rs`
/// (`0x2afb0d4: movabs $0x3ff0000000000000` => `1.0` second).
pub const ACCEPT_RETRY_SLEEP_SECS: f64 = 1.0;

/// Default listener maximum frame payload limit (`node115-listener-prefix`).
pub const DEFAULT_MAX_FRAME_BYTES: u64 = node115_listener_prefix::LISTENER_LIMIT;

/// Frame direction matching `.rodata` `0x7e1c9c` (`"in"`, `"out"`).
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
pub enum Direction {
    In,
    Out,
}

impl Direction {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::In => "in",
            Self::Out => "out",
        }
    }
}

/// Compression statistics matching `net_utils/src/tcp/lz4_stats.rs` (`"tcp_lz4/"`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Lz4DirectionCounters {
    /// Completed frames (adapter metric, including plain frames).
    pub frames: u64,
    /// Successful codec operations, even if the subsequent write fails.
    pub compressed_frames: u64,
    /// Actual uncompressed bytes processed by LZ4.
    pub raw_bytes: u64,
    /// Encoded LZ4 bytes including the inner size but excluding the TCP header.
    pub wire_bytes: u64,
}

impl Lz4DirectionCounters {
    // 0x47855db..0x47855f2 adds both lengths and increments one block.
    fn record_block(&mut self, raw: u64, encoded: u64) {
        self.raw_bytes = self.raw_bytes.wrapping_add(raw);
        self.wire_bytes = self.wire_bytes.wrapping_add(encoded);
        self.compressed_frames = self.compressed_frames.wrapping_add(1);
    }
}

#[derive(Clone, Debug)]
pub struct Lz4Stats {
    pub window: Duration,
    pub window_start: Instant,
    pub inbound: Lz4DirectionCounters,
    pub outbound: Lz4DirectionCounters,
}

impl Default for Lz4Stats {
    fn default() -> Self {
        Self::new()
    }
}

impl Lz4Stats {
    pub fn new() -> Self {
        Self {
            window: Duration::from_secs_f64(LZ4_STATS_WINDOW_SECS),
            window_start: Instant::now(),
            inbound: Lz4DirectionCounters::default(),
            outbound: Lz4DirectionCounters::default(),
        }
    }

    /// Record a completed frame. Only compressed bodies contribute codec bytes.
    pub fn record(&mut self, dir: Direction, raw_bytes: usize, wire_bytes: usize, compressed: bool) {
        let c = match dir {
            Direction::In => &mut self.inbound,
            Direction::Out => &mut self.outbound,
        };
        c.frames = c.frames.wrapping_add(1);
        if compressed {
            c.record_block(raw_bytes as u64, wire_bytes as u64);
        }
    }

    pub fn metric_prefix(dir: Direction, label: &str) -> String {
        format!("tcp_lz4/{}_{}", dir.as_str(), label)
    }

    pub fn compression_ratio(&self, dir: Direction) -> f64 {
        let c = match dir {
            Direction::In => &self.inbound,
            Direction::Out => &self.outbound,
        };
        if c.raw_bytes == 0 {
            1.0
        } else {
            c.wire_bytes as f64 / c.raw_bytes as f64
        }
    }
}

/// Per-peer and aggregate TCP traffic recorder matching
/// `net_utils/src/tcp/traffic_recorder.rs` (`30.0`s window, `"tcp_bytes"`).
#[derive(Clone, Debug)]
pub struct TrafficRecorder {
    pub window: Duration,
    pub window_start: Instant,
    pub in_bytes_by_ip: HashMap<IpAddr, u64>,
    pub out_bytes_by_ip: HashMap<IpAddr, u64>,
    pub total_in_bytes: u64,
    pub total_out_bytes: u64,
}

impl Default for TrafficRecorder {
    fn default() -> Self {
        Self::new()
    }
}

impl TrafficRecorder {
    pub fn new() -> Self {
        Self {
            window: Duration::from_secs_f64(TRAFFIC_RECORDER_WINDOW_SECS),
            window_start: Instant::now(),
            in_bytes_by_ip: HashMap::new(),
            out_bytes_by_ip: HashMap::new(),
            total_in_bytes: 0,
            total_out_bytes: 0,
        }
    }

    pub fn record(&mut self, dir: Direction, peer: IpAddr, bytes: usize) {
        let n = bytes as u64;
        match dir {
            // Byte counters wrap like the LZ4 counters above; a plain
            // `+=` panics on overflow in debug builds.
            Direction::In => {
                let peer_bytes = self.in_bytes_by_ip.entry(peer).or_insert(0);
                *peer_bytes = peer_bytes.wrapping_add(n);
                self.total_in_bytes = self.total_in_bytes.wrapping_add(n);
            }
            Direction::Out => {
                let peer_bytes = self.out_bytes_by_ip.entry(peer).or_insert(0);
                *peer_bytes = peer_bytes.wrapping_add(n);
                self.total_out_bytes = self.total_out_bytes.wrapping_add(n);
            }
        }
    }

    pub fn reset(&mut self, now: Instant) {
        self.in_bytes_by_ip.clear();
        self.out_bytes_by_ip.clear();
        self.total_in_bytes = 0;
        self.total_out_bytes = 0;
        self.window_start = now;
    }
}

/// Errors produced by framed TCP read/write/client operations, preserving exact
/// node #115 diagnostic prefixes.
#[derive(Debug)]
pub enum TcpError {
    Io(io::Error),
    OverLimit { payload_len: u32, maximum: u64 },
    FrameTooLarge(usize),
    Lz4(Lz4Error),
    BincodeDecode(DecodeError),
    BincodeEncode(EncodeError),
    NotConnected,
    IpNotV4(IpAddr),
    Connect(io::Error),
    Write(io::Error),
    Read(io::Error),
}

impl core::fmt::Display for TcpError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Io(e) => write!(f, "tcp io err: {e}"),
            Self::OverLimit {
                payload_len,
                maximum,
            } => write!(f, "tcp::read_bytes over limit @@ [len: {payload_len}] @ [max_len: {maximum}]"),
            Self::FrameTooLarge(n) => write!(f, "tcp outgoing frame length {n} exceeds u32::MAX"),
            Self::Lz4(e) => write!(f, "{e}"),
            Self::BincodeDecode(e) => write!(f, "TcpRead::bincode err: {e:?}"),
            Self::BincodeEncode(e) => write!(f, "TcpWrite::bincode err: {e:?}"),
            Self::NotConnected => write!(f, "TcpClient not connected"),
            Self::IpNotV4(ip) => write!(f, "ip not v4: {ip}"),
            Self::Connect(e) => write!(f, "TcpClient connect {e}"),
            Self::Write(e) => write!(f, "TcpClient write {e}"),
            Self::Read(e) => write!(f, "TcpClient read {e}"),
        }
    }
}

impl std::error::Error for TcpError {}

// The listener writer joins a borrowed raw slice and a resized owned
// LZ4 block at 0x2b7a6a9 before constructing the contiguous wire buffer.
fn select_body(
    payload: &[u8],
    port: u16,
    report: impl FnOnce(u64, u64),
) -> Result<
    (
        node115_tcp_compression_plan::Frame,
        std::borrow::Cow<'_, [u8]>,
    ),
    TcpError,
> {
    use node115_tcp_compression_plan::{Plan, plan};
    use std::borrow::Cow;

    match plan(payload.len() as u64, port.into())
        .map_err(|_| TcpError::FrameTooLarge(payload.len()))?
    {
        Plan::Raw(frame) => Ok((frame, Cow::Borrowed(payload))),
        Plan::Compress(cp) => {
            let encoded = compress_prepend_size(payload).map_err(TcpError::Lz4)?;
            let len = encoded.len();
            // The codec already includes the prefix. Its success implies
            // four initialized prefix bytes and a bounded sink count.
            let (frame, body) = cp
                .finish_buffer(
                    0,
                    (len - 4) as u64,
                    encoded,
                    |bytes, size| {
                        debug_assert_eq!(size, bytes.len() as u64);
                        Some(bytes.into_boxed_slice().into_vec())
                    },
                    report,
                )
                .map_err(|_| TcpError::FrameTooLarge(len))?;
            Ok((frame, Cow::Owned(body)))
        }
    }
}

/// Encode a payload into node #115's 5-byte framed wire representation
/// (`[u32 BE wire_len, u8 compressed_flag] || body`), honoring the exact
/// compression policy (`< 1025` bytes or port `3998`/`3999` => raw flag `0`;
/// otherwise LZ4 size-prepended flag `1`).
pub fn encode_frame(payload: &[u8], port: u16) -> Result<(Vec<u8>, bool), TcpError> {
    let (frame, body) = select_body(payload, port, |_, _| {})?;
    let mut out = Vec::with_capacity(5 + body.len());
    out.extend_from_slice(&frame.header);
    out.extend_from_slice(&body);
    Ok((out, frame.header[4] == 1))
}

/// Select the codec once and retain the wire and any LZ4 allocation
/// across partial writes. Poll the returned sender until complete.
/// The second result is the compression flag. The caller owns flushing.
pub fn prepare_write(
    payload: &[u8],
    port: u16,
) -> Result<(node115_owned_frame_send::FrameSender, bool), TcpError> {
    prepare_write_with(payload, port, |_, _| {})
}

fn prepare_write_with(
    payload: &[u8],
    port: u16,
    report: impl FnOnce(u64, u64),
) -> Result<(node115_owned_frame_send::FrameSender, bool), TcpError> {
    let (frame, body) = select_body(payload, port, report)?;
    let sender =
        node115_owned_frame_send::FrameSender::from_selected(body).map_err(TcpError::Write)?;
    Ok((sender, frame.header[4] == 1))
}

/// Write a single 5-byte framed message to `writer`, returning `(wire_bytes, compressed)`.
pub fn write_frame<W: Write>(
    writer: &mut W,
    payload: &[u8],
    port: u16,
) -> Result<(usize, bool), TcpError> {
    // Generic Write keeps write_all's Interrupted retry contract.
    let (sender, compressed) = prepare_write(payload, port)?;
    let written = sender.write_all(writer).map_err(TcpError::Write)?;
    writer.flush().map_err(TcpError::Write)?;
    Ok((written as usize, compressed))
}

// Socket path shared by metered and unmetered FramedTcpStream sends.
fn write_frame_with<W: Write>(
    writer: &mut W,
    payload: &[u8],
    port: u16,
    mut stats: Option<&mut Lz4Stats>,
) -> Result<(usize, bool), TcpError> {
    // 0x2b7a696 precedes both outer length admission and the first write.
    let (sender, compressed) = prepare_write_with(payload, port, |raw, encoded| {
        if let Some(stats) = stats.as_deref_mut() {
            stats.outbound.record_block(raw, encoded);
        }
    })?;
    // 0x5ab683b..54 propagates a send error even after a short write.
    let written = sender.write_socket(writer).map_err(TcpError::Write)?;
    writer.flush().map_err(TcpError::Write)?;
    if let Some(stats) = stats {
        stats.outbound.frames = stats.outbound.frames.wrapping_add(1);
    }
    Ok((written as usize, compressed))
}

#[cfg(test)]
mod send_traffic;
#[cfg(test)]
mod frame_stats;

fn write_recorded<W: Write>(
    writer: &mut W,
    payload: &[u8],
    port: u16,
    peer: IpAddr,
    traffic: &mut TrafficRecorder,
    stats: Option<&mut Lz4Stats>,
) -> Result<(usize, bool), TcpError> {
    struct Metered<'a, W> {
        inner: &'a mut W,
        peer: IpAddr,
        traffic: &'a mut TrafficRecorder,
        start_chunk: bool,
    }

    impl<W: Write> Write for Metered<'_, W> {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            // FrameSender offers the whole remaining chunk on each attempt.
            // #115 0x5ab6796 charges before I/O. Short writes loop
            // below the add until the chunk is exhausted.
            if self.start_chunk {
                self.traffic.record(Direction::Out, self.peer, buf.len());
                self.start_chunk = false;
            }
            let n = self.inner.write(buf)?;
            self.start_chunk = n == buf.len();
            Ok(n)
        }

        fn flush(&mut self) -> io::Result<()> {
            self.inner.flush()
        }
    }

    let mut metered = Metered {
        inner: writer,
        peer,
        traffic,
        start_chunk: true,
    };
    write_frame_with(&mut metered, payload, port, stats)
}

/// Read a single 5-byte framed message from `reader`, using node #115's
/// `node115-tcp-frame-plan` admission and `CHUNK_BYTES = 4_000_000` chunked reads,
/// followed by size-checked LZ4 decompression when `header.flag == 1`.
pub fn read_frame<R: Read>(
    reader: &mut R,
    max_wire_bytes: u64,
    max_decoded_bytes: u64,
) -> Result<(Vec<u8>, Header), TcpError> {
    read_frame_with(max_wire_bytes, max_decoded_bytes, None, |buf| {
        reader.read_exact(buf)
    })
}

fn read_frame_with(
    max_wire_bytes: u64,
    max_decoded_bytes: u64,
    stats: Option<&mut Lz4Stats>,
    mut read_exact: impl FnMut(&mut [u8]) -> io::Result<()>,
) -> Result<(Vec<u8>, Header), TcpError> {
    let mut hdr_bytes = [0u8; 5];
    read_exact(&mut hdr_bytes).map_err(TcpError::Read)?;
    let header = decode_header(&hdr_bytes);
    let plan = admit(header, max_wire_bytes).map_err(|OverLimit| TcpError::OverLimit {
        payload_len: header.payload_len,
        maximum: max_wire_bytes,
    })?;

    let mut raw = vec![0u8; plan.payload_len as usize];
    let mut completed = 0u64;
    while let Some((start, end)) = next_chunk(plan.payload_len, completed) {
        debug_assert!(end - start <= CHUNK_BYTES);
        read_exact(&mut raw[start as usize..end as usize]).map_err(TcpError::Read)?;
        completed = end;
    }

    let payload = if plan.decompress_after_read {
        decompress_size_prepended(&raw, max_decoded_bytes).map_err(TcpError::Lz4)?
    } else {
        raw
    };
    if let Some(stats) = stats {
        // 0x2b79c3b uses the decoder result length and the complete body.
        stats.record(
            Direction::In,
            payload.len(),
            header.payload_len as usize,
            plan.decompress_after_read,
        );
    }
    Ok((payload, header))
}

/// Encode `val` with `bincode-fork` standard config and transmit as a framed TCP message.
pub fn write_bincode_frame<W: Write, E: Encode>(
    writer: &mut W,
    val: E,
    port: u16,
) -> Result<(usize, bool), TcpError> {
    let bytes = encode_to_vec(val, standard()).map_err(TcpError::BincodeEncode)?;
    write_frame(writer, &bytes, port)
}

/// Receive a framed TCP message and decode `D` using `bincode-fork` with `bincode_limit`.
pub fn read_bincode_frame<R: Read, D: Decode>(
    reader: &mut R,
    max_wire_bytes: u64,
    max_decoded_bytes: u64,
    bincode_limit: Option<u64>,
) -> Result<D, TcpError> {
    let (payload, _hdr) = read_frame(reader, max_wire_bytes, max_decoded_bytes)?;
    let cfg = match bincode_limit {
        None => standard(),
        Some(n) => standard().with_limit_bytes(n),
    };
    let (val, _consumed) =
        decode_from_slice::<D>(&payload, cfg).map_err(TcpError::BincodeDecode)?;
    Ok(val)
}

/// Synchronous TCP stream wrapper integrating framing, LZ4 stats, and traffic recording.
#[derive(Debug)]
pub struct FramedTcpStream {
    stream: StdTcpStream,
    peer_addr: SocketAddr,
    context_port: u16,
    max_wire_bytes: u64,
    max_decoded_bytes: u64,
}

// Socket timeouts apply per syscall. Charge partial headers, bodies and
// writes to the same absolute deadline without extending a tighter guard.
struct TimedExchange<'a> {
    socket: &'a StdTcpStream,
    deadline: Instant,
    read_limit: Option<Duration>,
    write_limit: Option<Duration>,
}

impl TimedExchange<'_> {
    fn remaining(&self, limit: Option<Duration>) -> io::Result<Duration> {
        let left = self.deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(io::ErrorKind::TimedOut.into());
        }
        Ok(left.min(limit.unwrap_or(left)))
    }
}

impl Read for TimedExchange<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.socket
            .set_read_timeout(Some(self.remaining(self.read_limit)?))?;
        self.socket.read(buf)
    }
}

impl Write for TimedExchange<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.socket
            .set_write_timeout(Some(self.remaining(self.write_limit)?))?;
        self.socket.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.socket.flush()
    }
}

impl FramedTcpStream {
    /// Bound one greeting exchange and restore the stream's original
    /// socket timeouts before handing it to the long-lived reader.
    pub fn exchange_until<E: Encode, D: Decode>(
        &mut self,
        request: E,
        limit: u64,
        deadline: Instant,
    ) -> Result<D, TcpError> {
        let mut io = TimedExchange {
            socket: &self.stream,
            deadline,
            read_limit: self.stream.read_timeout().map_err(TcpError::Io)?,
            write_limit: self.stream.write_timeout().map_err(TcpError::Io)?,
        };
        let decoded_limit = self.max_decoded_bytes.min(limit);
        let result = write_bincode_frame(&mut io, request, self.context_port).and_then(|_| {
            read_bincode_frame(
                &mut io,
                self.max_wire_bytes.min(limit),
                decoded_limit,
                Some(decoded_limit),
            )
        });
        let read = self.stream.set_read_timeout(io.read_limit);
        let write = self.stream.set_write_timeout(io.write_limit);
        read.and(write).map_err(TcpError::Io)?;
        result
    }

    pub fn new(stream: StdTcpStream, max_wire_bytes: u64, max_decoded_bytes: u64) -> io::Result<Self> {
        let peer_addr = stream.peer_addr()?;
        Ok(Self::with_context(stream, peer_addr, peer_addr.port(), max_wire_bytes, max_decoded_bytes))
    }

    fn with_context(
        stream: StdTcpStream,
        peer_addr: SocketAddr,
        context_port: u16,
        max_wire_bytes: u64,
        max_decoded_bytes: u64,
    ) -> Self {
        let _ = stream.set_nodelay(true);
        let _ = stream.set_write_timeout(Some(Duration::from_secs_f64(DEFAULT_WRITE_TIMEOUT_SECS)));
        Self {
            stream,
            peer_addr,
            context_port,
            max_wire_bytes,
            max_decoded_bytes,
        }
    }

    pub fn peer_addr(&self) -> SocketAddr {
        self.peer_addr
    }

    /// INFERRED #115 RE-012-peer-ingress. Transfer the admitted socket
    /// to the NV reader. This wrapper does not buffer bytes between frames.
    pub fn into_inner(self) -> StdTcpStream {
        self.stream
    }

    /// Traffic counts each attempted wire chunk once, even on failure.
    /// LZ4 counts completed compression independently of write success.
    pub fn send_bytes(
        &mut self,
        payload: &[u8],
        lz4_stats: Option<&mut Lz4Stats>,
        traffic: Option<&mut TrafficRecorder>,
    ) -> Result<(), TcpError> {
        match traffic {
            Some(rec) => write_recorded(
                &mut self.stream,
                payload,
                self.context_port,
                self.peer_addr.ip(),
                rec,
                lz4_stats,
            ),
            None => write_frame_with(&mut self.stream, payload, self.context_port, lz4_stats),
        }?;
        Ok(())
    }

    /// Traffic counts each requested span, including a failed read. LZ4
    /// statistics still require a successfully decoded frame.
    pub fn recv_bytes(
        &mut self,
        lz4_stats: Option<&mut Lz4Stats>,
        mut traffic: Option<&mut TrafficRecorder>,
    ) -> Result<Vec<u8>, TcpError> {
        let (payload, _) = read_frame_with(
            self.max_wire_bytes,
            self.max_decoded_bytes,
            lz4_stats,
            |buf| {
                // 0x5ab3a80 charges once before I/O, outside the short-read loop.
                if let Some(rec) = traffic.as_deref_mut() {
                    rec.record(Direction::In, self.peer_addr.ip(), buf.len());
                }
                self.stream.read_exact(buf)
            },
        )?;
        Ok(payload)
    }

    pub fn send_bincode<E: Encode>(&mut self, val: E) -> Result<(), TcpError> {
        let bytes = encode_to_vec(val, standard()).map_err(TcpError::BincodeEncode)?;
        self.send_bytes(&bytes, None, None)
    }

    pub fn recv_bincode<D: Decode>(&mut self, limit: Option<u64>) -> Result<D, TcpError> {
        let bytes = self.recv_bytes(None, None)?;
        let cfg = match limit {
            None => standard(),
            Some(n) => standard().with_limit_bytes(n),
        };
        let (val, _) = decode_from_slice::<D>(&bytes, cfg).map_err(TcpError::BincodeDecode)?;
        Ok(val)
    }

    /// The gossip request reader supplies the same ceiling for the wire body,
    /// decompressed payload and decoder. Keep any tighter transport limits.
    pub fn recv_limited_bincode<D: Decode>(&mut self, limit: u64) -> Result<D, TcpError> {
        let decoded_limit = self.max_decoded_bytes.min(limit);
        read_bincode_frame(
            &mut self.stream,
            self.max_wire_bytes.min(limit),
            decoded_limit,
            Some(decoded_limit),
        )
    }
}

/// Framed TCP client matching `net_utils/src/tcp/tcp_client.rs`.
#[derive(Debug)]
pub struct TcpClient {
    addr: SocketAddr,
    desc: String,
    connect_timeout: Duration,
    max_wire_bytes: u64,
    max_decoded_bytes: u64,
    stream: Option<FramedTcpStream>,
}

impl TcpClient {
    pub fn new(addr: SocketAddr, desc: impl Into<String>) -> Result<Self, TcpError> {
        if !addr.ip().is_ipv4() {
            return Err(TcpError::IpNotV4(addr.ip()));
        }
        Ok(Self {
            addr,
            desc: desc.into(),
            connect_timeout: Duration::from_secs(5),
            max_wire_bytes: DEFAULT_MAX_FRAME_BYTES,
            max_decoded_bytes: DEFAULT_MAX_FRAME_BYTES,
            stream: None,
        })
    }

    pub fn desc(&self) -> &str {
        &self.desc
    }

    pub fn is_connected(&self) -> bool {
        self.stream.is_some()
    }

    pub fn connect(&mut self) -> Result<(), TcpError> {
        // A failed (re)connect must not leave the previous stream in
        // place: `is_connected` would keep reporting true and the next
        // send would go out on the stale connection the caller just
        // tried to replace, the same reason send/read errors drop it.
        let framed = StdTcpStream::connect_timeout(&self.addr, self.connect_timeout)
            .and_then(|raw| {
                FramedTcpStream::new(raw, self.max_wire_bytes, self.max_decoded_bytes)
            })
            .map_err(TcpError::Connect);
        match framed {
            Ok(framed) => {
                self.stream = Some(framed);
                Ok(())
            }
            Err(error) => {
                self.stream = None;
                Err(error)
            }
        }
    }

    pub fn disconnect(&mut self) {
        self.stream = None;
    }

    /// Read a response using the caller's protocol-specific frame budget.
    /// Gossip selects this budget per request (0x2b6a7d2..0x2b6a917).
    pub fn send_bincode_and_read_bytes<Req: Encode>(
        &mut self,
        req: Req,
        limit: u64,
    ) -> Result<Vec<u8>, TcpError> {
        let stream = self.stream.as_mut().ok_or(TcpError::NotConnected)?;
        let result = stream.send_bincode(req).and_then(|()| {
            read_frame(&mut stream.stream, limit, limit).map(|(bytes, _)| bytes)
        });
        if result.is_err() {
            self.stream = None;
        }
        result
    }

    pub fn send_bincode_and_read_response<Req: Encode, Resp: Decode>(
        &mut self,
        req: Req,
        bincode_limit: Option<u64>,
    ) -> Result<Resp, TcpError> {
        let stream = self.stream.as_mut().ok_or(TcpError::NotConnected)?;
        if let Err(e) = stream.send_bincode(req) {
            self.stream = None;
            return Err(e);
        }
        match stream.recv_bincode(bincode_limit) {
            Ok(resp) => Ok(resp),
            Err(e) => {
                self.stream = None;
                Err(e)
            }
        }
    }
}

/// Framed TCP listener matching `net_utils/src/tcp/tcp_listener.rs`.
#[derive(Debug)]
pub struct TcpListener {
    inner: StdTcpListener,
    bind_port: u16,
    max_wire_bytes: u64,
    max_decoded_bytes: u64,
}

impl TcpListener {
    pub fn bind(addr: SocketAddr) -> io::Result<Self> {
        let inner = StdTcpListener::bind(addr)?;
        Ok(Self {
            inner,
            bind_port: addr.port(),
            max_wire_bytes: DEFAULT_MAX_FRAME_BYTES,
            max_decoded_bytes: DEFAULT_MAX_FRAME_BYTES,
        })
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }

    pub fn accept(&self) -> io::Result<(FramedTcpStream, SocketAddr)> {
        let (raw, addr) = self.inner.accept()?;
        // 0x2afb7ae..0x2afb7c7 passes the requested local port to 0x4784d00.
        let framed = FramedTcpStream::with_context(
            raw, addr, self.bind_port, self.max_wire_bytes, self.max_decoded_bytes,
        );
        Ok((framed, addr))
    }
}

#[cfg(test)]
mod context_tests {
    use super::*;

    #[test]
    fn traffic_counters_wrap_like_the_lz4_counters() {
        let peer: IpAddr = [192, 0, 2, 1].into();
        let mut rec = TrafficRecorder::new();
        rec.in_bytes_by_ip.insert(peer, u64::MAX - 2);
        rec.out_bytes_by_ip.insert(peer, u64::MAX - 2);
        rec.total_in_bytes = u64::MAX - 2;
        rec.total_out_bytes = u64::MAX - 2;
        rec.record(Direction::In, peer, 5);
        rec.record(Direction::Out, peer, 5);
        assert_eq!(rec.in_bytes_by_ip[&peer], 2);
        assert_eq!(rec.out_bytes_by_ip[&peer], 2);
        assert_eq!((rec.total_in_bytes, rec.total_out_bytes), (2, 2));
    }

    #[test]
    fn accept_retains_requested_port_and_dial_uses_destination_port() {
        let listener = TcpListener::bind(([127, 0, 0, 1], 0).into()).unwrap();
        let destination = listener.local_addr().unwrap();
        let dial = StdTcpStream::connect(destination).unwrap();
        let (accepted, peer) = listener.accept().unwrap();
        assert_eq!(accepted.peer_addr, peer);
        assert_ne!(peer.port(), 0);
        assert_eq!(accepted.context_port, 0);
        let outgoing = FramedTcpStream::new(dial, 1024, 1024).unwrap();
        assert_eq!(outgoing.context_port, destination.port());
    }

    #[test]
    fn limited_bincode_and_exchange_honor_tighter_transport_decoded_limit() {
        // `vec![0u64; 4]` encodes to 5 wire bytes (`[4, 0, 0, 0, 0]`) while
        // bincode's byte-limit accounting charges 8 (len) + 4 * 8 = 40 bytes.
        let payload = vec![0u64, 0, 0, 0];

        // 1. `recv_limited_bincode`: tighter `max_decoded_bytes` (39 < 40) must
        //    reject even when `limit` (100) exceeds the decoded size.
        let listener = TcpListener::bind(([127, 0, 0, 1], 0).into()).unwrap();
        let addr = listener.local_addr().unwrap();
        let client_raw = StdTcpStream::connect(addr).unwrap();
        let (server_raw, _) = listener.inner.accept().unwrap();
        let mut sender = FramedTcpStream::new(client_raw, 1024, 1024).unwrap();
        let mut receiver = FramedTcpStream::new(server_raw, 1024, 39).unwrap();
        sender.send_bincode(&payload).unwrap();
        assert!(matches!(
            receiver.recv_limited_bincode::<Vec<u64>>(100),
            Err(TcpError::BincodeDecode(DecodeError::LimitExceeded))
        ));

        // Exact boundary (`max_decoded_bytes == 40`) succeeds.
        let mut exact_receiver = FramedTcpStream::new(receiver.stream, 1024, 40).unwrap();
        sender.send_bincode(&payload).unwrap();
        assert_eq!(exact_receiver.recv_limited_bincode::<Vec<u64>>(100).unwrap(), payload);

        // 2. `exchange_until`: tighter `max_decoded_bytes` (39 < 40) must also
        //    clamp the bincode decoder limit when `limit` (100) is larger.
        let listener = TcpListener::bind(([127, 0, 0, 1], 0).into()).unwrap();
        let addr = listener.local_addr().unwrap();
        let reply = payload.clone();
        let responder = std::thread::spawn(move || {
            let (mut server, _) = listener.accept().unwrap();
            let req: u8 = server.recv_limited_bincode(100).unwrap();
            assert_eq!(req, 7);
            server.send_bincode(&reply).unwrap();
        });
        let raw = StdTcpStream::connect(addr).unwrap();
        let mut tight = FramedTcpStream::new(raw, 1024, 39).unwrap();
        let err = tight
            .exchange_until::<u8, Vec<u64>>(7, 100, Instant::now() + Duration::from_secs(5))
            .unwrap_err();
        responder.join().unwrap();
        assert!(matches!(
            err,
            TcpError::BincodeDecode(DecodeError::LimitExceeded)
        ));
    }
}

#[cfg(test)]
mod frame_ownership {
    use super::*;
    use std::borrow::Cow;

    #[test]
    fn raw_uses_original_slice() {
        for (length, port) in [(0, 4000), (1024, 4000), (1025, 3998), (65535, 3999)] {
            let input = vec![7; length];
            let (frame, body) = select_body(&input, port, |_, _| {}).unwrap();
            assert!(matches!(body, Cow::Borrowed(_)));
            assert!(std::ptr::eq(body.as_ref(), input.as_slice()));
            assert_eq!(frame.header[4], 0);
            let (wire, compressed) = encode_frame(&input, port).unwrap();
            assert!(!compressed);
            assert_eq!(&wire[5..], input);
        }
    }

    #[test]
    fn selected_buffer_has_no_unused_tail() {
        for length in [1025, 65534, 65535, 65536] {
            let input = vec![42; length];
            let (frame, body) = select_body(&input, 4000, |_, _| {}).unwrap();
            let Cow::Owned(bytes) = body else {
                panic!("missing compressed owner")
            };
            assert_eq!(bytes.capacity(), bytes.len());
            assert_eq!(frame.selected_len, bytes.len() as u64);
            let (wire, compressed) = encode_frame(&input, 4000).unwrap();
            assert!(compressed);
            assert_eq!(&wire[..4], &(bytes.len() as u32).to_be_bytes());
            assert_eq!(wire[4], 1);
            assert_eq!(&wire[5..9], &(length as u32).to_le_bytes());
            assert_eq!(&wire[5..], bytes);
            assert_eq!(
                decompress_size_prepended(&bytes, length as u64).unwrap(),
                input
            );
        }
    }
}

#[cfg(test)]
mod connect_tests {
    use super::*;

    #[test]
    fn a_failed_reconnect_drops_the_stale_stream() {
        let listener = TcpListener::bind(([127, 0, 0, 1], 0).into()).unwrap();
        let addr = listener.local_addr().unwrap();
        let mut client = TcpClient::new(addr, "test").unwrap();
        client.connect().unwrap();
        assert!(client.is_connected());
        // Point the client at a port nothing listens on and reconnect:
        // the failure must not leave the old stream reported as live.
        let dead = StdTcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0))).unwrap();
        client.addr = dead.local_addr().unwrap();
        drop(dead);
        assert!(client.connect().is_err());
        assert!(!client.is_connected());
    }
}
