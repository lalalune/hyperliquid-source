//! Outbound TCP in node #115. The RPC caller and the queued sender use
//! different write deadlines and have different connection lifetimes.

use super::{
    asynchronous::{ChunkTimeout, Stream},
    deadline,
};
use anyhow::{Error, Result, bail};
use node115_base::build_mode::cached_arguments;
use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    time::Instant,
};
use tokio::net::TcpStream;

#[cfg(test)]
use {std::future::Future, tokio::time::timeout};

impl Stream<TcpStream> {
    // The poll hands the socket to the concrete constructor via 0x64e7540.
    fn from_socket(socket: TcpStream, ip: Ipv4Addr, port: u16) -> Self {
        Self::new(socket, ip, port)
    }

    /// 0x5ab3b90 checks the saved address only after connecting. Transport
    /// errors take precedence over the address family diagnostic.
    pub async fn connect(address: SocketAddr) -> Result<Self> {
        let socket = TcpStream::connect(address).await?;
        let IpAddr::V4(ip) = address.ip() else {
            bail!("ip not v4");
        };
        Ok(Self::from_socket(socket, ip, address.port()))
    }
}

/// The optional stream occupies the first 0x98 bytes in the release build.
#[cfg(not(test))]
#[repr(C)]
pub struct Client {
    stream: Option<Stream>,
    description: String,
    address: SocketAddr,
}

/// Test builds take the socket type as a parameter so that the write poll
/// 0x5ab2e60 can be replayed against scripted socket results
/// (RE-012-i3911-client-write-replay). Other builds keep the non-generic
/// type, so the write future is still instantiated in this crate.
#[cfg(test)]
#[repr(C)]
pub struct Client<S = TcpStream> {
    stream: Option<Stream<S>>,
    description: String,
    address: SocketAddr,
}

/// Expands the items once for `Client`, or in test builds once for any
/// writable (`read:` readable and writable) socket type.
macro_rules! socket_impl {
    (read: $($item:item)*) => {
        socket_impl!(@ [tokio::io::AsyncRead + tokio::io::AsyncWrite] $($item)*);
    };
    (@ [$($bound:tt)*] $($item:item)*) => {
        #[cfg(not(test))]
        impl Client {
            $($item)*
        }

        #[cfg(test)]
        impl<S: $($bound)* + Unpin> Client<S> {
            $($item)*
        }
    };
    ($($item:item)*) => {
        socket_impl!(@ [tokio::io::AsyncWrite] $($item)*);
    };
}

socket_impl! {
    // Both arguments at 0x5ab2f75 stream through their own 10,000-byte
    // writers. The quoted description is borrowed at client +0x98.
    #[inline(always)]
    fn disconnected(&self) -> Error {
        use node115_base::limited_display::LimitedDisplay;
        Error::msg(format!(
            "{} @@ [self.desc: {:?}]",
            LimitedDisplay(format_args!("TcpClient not connected")),
            LimitedDisplay(&self.description)
        ))
    }
}

impl Client {
    pub fn new(address: SocketAddr, description: String) -> Self {
        Self {
            stream: None,
            description,
            address,
        }
    }

    pub fn is_connected(&self) -> bool {
        self.stream.is_some()
    }

    /// Only a successful replacement drops an existing stream (0x5ab2c14).
    /// The formatted label is freed first (0x5ab2c0e), so the result is
    /// bound before the assignment.
    pub async fn connect(&mut self, seconds: f64) -> Result<()> {
        let address = self.address;
        let stream = deadline::connect(
            Stream::connect(address),
            seconds,
            &format!("TcpClient connect {}", self.description),
        )
        .await?;
        self.stream = Some(stream);
        Ok(())
    }
}

socket_impl! {
    /// The overall deadline is separate from the per-chunk timer.
    /// An interrupted frame can leave the stream between frame boundaries.
    pub async fn write(&mut self, payload: &[u8], seconds: f64) -> Result<()> {
        // 0x5ab2edc starts in automatic mode. The outer future owns
        // connection invalidation after the inner operation completes.
        let result = self.write_inner(payload, seconds, false).await;
        if result.is_err() {
            self.stream = None;
        }
        result
    }

    async fn write_inner(&mut self, payload: &[u8], seconds: f64, raw: bool) -> Result<()> {
        let Some(stream) = &mut self.stream else {
            return Err(self.disconnected());
        };
        // 0x5ab354b clears the tag. At 0x5ab6a6c this selects the default
        // chunk delay even though the inactive payload contains 60.0.
        deadline::transfer(
            async {
                if raw {
                    stream.write_raw(payload).await
                } else {
                    stream.write_timed(payload, ChunkTimeout::DEFAULT).await
                }
            },
            seconds,
            &format!("TcpClient write {}", self.description),
        )
        .await
    }
}

socket_impl! { read:
    /// The response decoder runs after the frame deadline completes.
    /// A failed decode, read or deadline invalidates the connection.
    pub async fn read_response<T>(
        &mut self,
        limit: u64,
        seconds: f64,
        decode: impl FnOnce(&[u8]) -> Result<T>,
    ) -> Result<T> {
        let mut decode = Some(decode);
        self.read_response_with(limit, seconds, |bytes, _, _, _| {
            decode.take().expect("one response per request")(bytes)
        })
        .await
    }

    /// Pass the original byte budget, decode mode and connection description
    /// to the response codec. The instance at 0x59f801a selects mode one.
    pub async fn read_response_with<T>(
        &mut self,
        limit: u64,
        seconds: f64,
        decode: impl FnMut(&[u8], u64, bool, &str) -> Result<T>,
    ) -> Result<T> {
        self.read_response_with_alert(limit, seconds, super::asynchronous::ignore_alert, decode)
            .await
    }

    /// The RPC reader calls the critical-message handler at 0x5ab4cec
    /// before building the separate, description-free error. The handler
    /// owns any filtering and delivery. A rejected frame skips decoding.
    pub async fn read_response_with_alert<T>(
        &mut self,
        limit: u64,
        seconds: f64,
        alert: impl FnMut(std::fmt::Arguments<'_>),
        decode: impl FnMut(&[u8], u64, bool, &str) -> Result<T>,
    ) -> Result<T> {
        let result = self.read_inner(limit, seconds, true, alert, decode).await;
        if result.is_err() {
            self.stream = None;
        }
        result
    }

    async fn read_inner<T>(
        &mut self,
        limit: u64,
        seconds: f64,
        mode: bool,
        alert: impl FnMut(std::fmt::Arguments<'_>),
        mut decode: impl FnMut(&[u8], u64, bool, &str) -> Result<T>,
    ) -> Result<T> {
        let Some(stream) = &mut self.stream else {
            return Err(self.disconnected());
        };
        let bytes = deadline::transfer(
            stream.read_bytes(false, &self.description, limit, alert),
            seconds,
            &format!("TcpClient read {}", self.description),
        )
        .await?;
        // 0x59f8ef4..0x59f8f34 forwards the full limit after the timer.
        decode(&bytes, limit, mode, &self.description)
    }

    /// What the exchange at 0x59f73d0 does once connected
    /// (RE-012-i3911-client-read-replay): encode after the connection
    /// exists (0x59f7e11), write within 2.0 s (0x59f7c9c), then read at most
    /// 40,000,000 bytes within 6.0 s in decode mode one
    /// (0x59f7feb..0x59f801a). The read logs through the frame reader's
    /// handler, which #115 delivers to the log sink 0x150b310.
    async fn request<T>(
        &mut self,
        encode: impl FnOnce() -> Result<Vec<u8>>,
        alert: impl FnMut(std::fmt::Arguments<'_>),
        decode: impl FnMut(&[u8], u64, bool, &str) -> Result<T>,
    ) -> Result<T> {
        self.write(&encode()?, 2.0).await?;
        self.read_response_with_alert(40_000_000, 6.0, alert, decode)
            .await
    }
}

impl Client {
    /// The exchange at 0x59f7c13..0x59f903f owns one client per request
    /// (RE-012-i3911-rpc-exchange-teardown). The future stores the None tag
    /// at +0x1d10 (0x59f7bac) and the description at +0x1da8, and every
    /// completed exchange, including a connect error, passes the teardown at
    /// 0x59f8836..0x59f8861: the stream is dropped through 0x5a50650 unless
    /// the tag is still 2, then the description is freed. `alert` receives
    /// the frame reader's over-limit line, which #115 sends to 0x150b310.
    /// The caller supplies the codecs and any surrounding deadline.
    pub async fn exchange<T>(
        address: SocketAddr,
        description: String,
        encode: impl FnOnce() -> Result<Vec<u8>>,
        alert: impl FnMut(std::fmt::Arguments<'_>),
        decode: impl FnMut(&[u8], u64, bool, &str) -> Result<T>,
    ) -> Result<T> {
        let mut client = Self::new(address, description);
        client.connect(2.0).await?;
        client.request(encode, alert, decode).await
    }
}

/// Per-destination state retained across dequeues at 0x5a7f6f0.
#[cfg(not(test))]
#[repr(C)]
pub struct Outbound {
    client: Client,
    failed_at: Option<Instant>,
    reject_before: Option<Instant>,
    connected_before: bool,
    dropped: u64,
}

/// Test builds take the client as a parameter so that the worker poll
/// 0x5a7f6f0 can be replayed with scripted connections
/// (RE-012-i3911-outbound-worker-replay). Other builds keep the concrete
/// client and call its inherent methods.
#[cfg(test)]
#[repr(C)]
pub struct Outbound<L = Client> {
    client: L,
    failed_at: Option<Instant>,
    reject_before: Option<Instant>,
    connected_before: bool,
    dropped: u64,
}

/// What the queued sender uses of its client, in test builds.
#[cfg(test)]
trait Link {
    fn is_connected(&self) -> bool;
    async fn connect(&mut self, seconds: f64) -> Result<()>;
    async fn write(&mut self, payload: &[u8], seconds: f64) -> Result<()>;
}

#[cfg(test)]
impl Link for Client {
    fn is_connected(&self) -> bool {
        Client::is_connected(self)
    }

    async fn connect(&mut self, seconds: f64) -> Result<()> {
        Client::connect(self, seconds).await
    }

    async fn write(&mut self, payload: &[u8], seconds: f64) -> Result<()> {
        Client::write(self, payload, seconds).await
    }
}

/// Expands the items once for `Outbound`, or in test builds once for any
/// `Link`.
macro_rules! link_impl {
    ($($item:item)*) => {
        #[cfg(not(test))]
        impl Outbound {
            $($item)*
        }

        // Only test builds have the bound, and only this module uses it.
        #[cfg(test)]
        #[allow(private_bounds)]
        impl<L: Link> Outbound<L> {
            $($item)*
        }
    };
}

#[cfg(all(target_os = "linux", target_arch = "x86_64", not(debug_assertions)))]
const _: () = {
    use std::mem::{offset_of, size_of};
    assert!(size_of::<Client>() == 0xd0);
    assert!(offset_of!(Client, description) == 0x98);
    assert!(offset_of!(Client, address) == 0xb0);
    assert!(offset_of!(Outbound, failed_at) == 0xd0);
    assert!(offset_of!(Outbound, reject_before) == 0xe0);
    assert!(offset_of!(Outbound, connected_before) == 0xf0);
    assert!(offset_of!(Outbound, dropped) == 0xf8);
};

fn age(now: Instant, since: Instant) -> f64 {
    let elapsed = now.saturating_duration_since(since);
    elapsed.as_secs() as f64 + f64::from(elapsed.subsec_nanos()) / 1_000_000_000.0
}

impl Outbound {
    pub fn new(address: SocketAddr, description: String) -> Self {
        Self {
            client: Client::new(address, description),
            failed_at: None,
            reject_before: None,
            connected_before: false,
            dropped: 0,
        }
    }

    /// Drops since the most recent successful connection, including
    /// stale items, suppressed reconnects and failed writes.
    pub fn dropped(&self) -> u64 {
        self.dropped
    }

    /// Process one queued item. Returns true only for a completed write.
    /// A failed send is consumed, never retried on a new connection.
    pub async fn send(&mut self, queued: Instant, payload: &[u8]) -> bool {
        self.send_at(queued, payload, Instant::now, cached_arguments)
            .await
    }
}

link_impl! {
    fn failed(&mut self, now: impl FnOnce() -> Instant, arguments: impl FnOnce() -> &'static str) {
        // 0x5a7fc37 (dial) and 0x5a7fe68 (write) check the cache
        // only on entry to a failure streak. Every failure restarts the timer.
        if self.failed_at.is_none() {
            arguments();
        }
        self.failed_at = Some(now());
    }

    fn connected(&mut self, started: Instant, arguments: impl FnOnce() -> &'static str) {
        // 0x5a7fc72 checks the cache even on the first successful dial.
        arguments();
        if self.failed_at.is_some() || self.connected_before {
            self.reject_before = Some(started);
        }
        self.connected_before = true;
        self.failed_at = None;
        self.dropped = 0;
    }

    fn drop_item(&mut self) -> bool {
        self.dropped = self.dropped.saturating_add(1);
        false
    }

    async fn send_at(
        &mut self,
        queued: Instant,
        payload: &[u8],
        mut now: impl FnMut() -> Instant,
        arguments: impl Fn() -> &'static str,
    ) -> bool {
        if age(now(), queued) > 5.0 {
            return self.drop_item();
        }
        let cooling_down = self.failed_at.is_some_and(|last| age(now(), last) < 2.0);
        if !cooling_down && !self.client.is_connected() {
            let started = now();
            match self.client.connect(2.0).await {
                Ok(()) => self.connected(started, &arguments),
                Err(error) => {
                    self.failed(&mut now, &arguments);
                    drop(error);
                }
            }
        }
        if age(now(), queued) > 5.0
            || !self.client.is_connected()
            || self.reject_before.is_some_and(|start| queued < start)
        {
            return self.drop_item();
        }
        if let Err(error) = self.client.write(payload, 20.0).await {
            self.failed(&mut now, &arguments);
            drop(error);
            return self.drop_item();
        }
        true
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod retry_tests;

#[cfg(test)]
mod write_replay_115;

#[cfg(test)]
mod read_replay_115;

#[cfg(test)]
mod outbound_replay_115;

#[cfg(test)]
mod connect_replay_115;
