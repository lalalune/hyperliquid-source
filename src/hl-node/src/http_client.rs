//! The outgoing HTTP client of node #115 (`base/src/http_client.rs`) with the
//! address override of its `hyper-fork`.
//!
//! Observed in #115 (research/work-items/RE-012-i11360-https-client):
//! - `0x15a02d0` builds one client with a 10 s limit, 300 ms address fallback,
//!   plain `http` allowed and `url_to_socket_addr: None`. The two other places
//!   that build a client also write `None`, so the override is never set there.
//! - The send future `0x2ae7fd0` posts a JSON body, puts one limit on the
//!   response head and another on the body, and never reads the status.
//! - The connector `0x17457f0` resolves the name first. `ConnectingTcp::new`
//!   `0x2e7c100` then looks for the override.
//!
//! The `hyper-fork` crate decides about overrides. The rest of hyper is not in
//! this repository, so HTTP/1.1 is written here over tokio. This build only opens loopback connections and never asks a DNS
//! server: names other than `localhost` need a resolver from the caller.

use std::fmt;
use std::future::Future;
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use hyper_fork::client::HttpConnector;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::tls_client::{
    HttpsConnectorConfig, OutgoingTlsConnector, ParsedHttpsUrl, TlsClientError, parse_url,
};

/// `10.0` at client offset `0xb8` (`0x15a02d0`).
pub const TIMEOUT: Duration = Duration::from_secs(10);
/// `0x11e1a300` ns, the delay before the second address family is tried.
pub const FALLBACK_DELAY: Duration = Duration::from_millis(300);
/// `--max-time 300` of every curl command (`0x1535930`).
pub const DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(300);
/// hyper's default limits for a message head.
const MAX_HEAD: usize = 8192 + 4096 * 100;
const MAX_HEADERS: usize = 100;

pub type Resolver = Arc<dyn Fn(&str, u16) -> io::Result<Vec<SocketAddr>> + Send + Sync>;

#[derive(Debug)]
pub enum HttpClientError {
    Url(TlsClientError),
    Tls(TlsClientError),
    /// `error trying to connect: ` and the cause.
    Connect(String),
    /// `connection closed before message completed`.
    Closed,
    Parse(&'static str),
    Body(String),
    Io(io::Error),
    /// `lu::timeout {context}: deadline has elapsed`.
    Timeout(String),
    /// A download that `curl -fsS` would report as failed.
    Download(String),
}

impl fmt::Display for HttpClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Url(err) => write!(f, "{err}"),
            Self::Tls(err) => write!(f, "error trying to connect: {err}"),
            Self::Connect(cause) => write!(f, "error trying to connect: {cause}"),
            Self::Closed => f.write_str("connection closed before message completed"),
            Self::Parse(text) => f.write_str(text),
            Self::Body(cause) => write!(f, "error reading a body from connection: {cause}"),
            Self::Io(err) => write!(f, "connection error: {err}"),
            Self::Timeout(context) => write!(f, "lu::timeout {context}: deadline has elapsed"),
            Self::Download(cause) => f.write_str(cause),
        }
    }
}

impl std::error::Error for HttpClientError {}

/// Names this build can resolve by itself.
fn offline_resolver(host: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
    if host.eq_ignore_ascii_case("localhost") {
        return Ok(vec![
            (Ipv6Addr::LOCALHOST, port).into(),
            (Ipv4Addr::LOCALHOST, port).into(),
        ]);
    }
    Err(io::Error::new(
        io::ErrorKind::NotFound,
        format!("no lookup of {host} in this offline build"),
    ))
}

pub struct HttpClientConfig {
    pub tls: HttpsConnectorConfig,
    /// Holds `url_to_socket_addr`: pieces of URLs, each with the only address to
    /// use for a URL that contains it. Its other settings are not used.
    pub http: HttpConnector,
    pub timeout: Duration,
    pub resolver: Resolver,
}

impl Default for HttpClientConfig {
    fn default() -> Self {
        Self {
            tls: HttpsConnectorConfig::default(),
            http: HttpConnector::new(),
            timeout: TIMEOUT,
            resolver: Arc::new(offline_resolver),
        }
    }
}

pub struct HttpClient {
    tls: OutgoingTlsConnector,
    config: HttpClientConfig,
}

impl HttpClient {
    pub fn new(config: HttpClientConfig) -> Result<Self, HttpClientError> {
        let tls = OutgoingTlsConnector::from_config(&config.tls).map_err(HttpClientError::Tls)?;
        Ok(Self { tls, config })
    }

    /// Send `body` with `content-type: application/json` and return the reply
    /// as text, whatever its status. Invalid UTF-8 is replaced.
    pub async fn post_json(&self, url: &str, body: &str) -> Result<String, HttpClientError> {
        let (https, target) = parse_url(url).map_err(HttpClientError::Url)?;
        let authority = authority(https, &target);
        let origin = format!("{}://{authority}", if https { "https" } else { "http" });
        let request = request_bytes(&authority, &target.path_and_query, body);

        let mut reply = self
            .timed(format!("http_send_request_raw:{origin}"), async {
                let mut reply = self.connect(https, &origin, &target).await?;
                reply.send(&request).await?;
                let (_, framing) = reply.head().await?;
                Ok((reply, framing))
            })
            .await?;
        let bytes = self
            .timed(format!("http_read_body:{origin}"), reply.0.body(reply.1))
            .await?;
        Ok(String::from_utf8_lossy(&bytes).into_owned())
    }

    /// What the `curl -fsS --max-time 300 [--connect-timeout N] URL` commands of
    /// #115 (`0x1535930`) do: no redirects, and a status from 400 is an error.
    pub async fn download(
        &self,
        url: &str,
        connect_timeout: Option<Duration>,
    ) -> Result<Vec<u8>, HttpClientError> {
        let (https, target) = parse_url(url).map_err(HttpClientError::Url)?;
        let authority = authority(https, &target);
        let origin = format!("{}://{authority}", if https { "https" } else { "http" });
        let request = format!(
            "GET {} HTTP/1.1\r\nhost: {authority}\r\naccept: */*\r\nconnection: close\r\n\r\n",
            target.path_and_query
        );
        let late = |what: &str, limit: Duration| {
            HttpClientError::Download(format!("{what} timed out after {} s", limit.as_secs()))
        };
        let work = async {
            let connecting = self.connect(https, &origin, &target);
            let mut reply = match connect_timeout {
                Some(limit) => tokio::time::timeout(limit, connecting)
                    .await
                    .map_err(|_| late("connection", limit))??,
                None => connecting.await?,
            };
            reply.send(request.as_bytes()).await?;
            let (status, framing) = reply.head().await?;
            if status >= 400 {
                return Err(HttpClientError::Download(format!(
                    "the requested URL returned error: {status}"
                )));
            }
            reply.body(framing).await
        };
        tokio::time::timeout(DOWNLOAD_TIMEOUT, work)
            .await
            .unwrap_or_else(|_| Err(late("operation", DOWNLOAD_TIMEOUT)))
    }

    /// An open connection, encrypted for `https`.
    async fn connect(
        &self,
        https: bool,
        origin: &str,
        target: &ParsedHttpsUrl,
    ) -> Result<Reply, HttpClientError> {
        let stream = self.dial(origin, target).await?;
        let stream: Box<dyn Stream> = if https {
            let tls = self.tls.connect(&target.host, stream).await;
            Box::new(tls.map_err(HttpClientError::Tls)?)
        } else {
            Box::new(stream)
        };
        Ok(Reply {
            stream,
            buffer: Vec::new(),
            at: 0,
        })
    }

    /// `lu::timeout`.
    async fn timed<T>(
        &self,
        context: String,
        work: impl Future<Output = Result<T, HttpClientError>>,
    ) -> Result<T, HttpClientError> {
        tokio::time::timeout(self.config.timeout, work)
            .await
            .unwrap_or(Err(HttpClientError::Timeout(context)))
    }

    /// Lookup, then override, then the first family and 300 ms later the other.
    async fn dial(
        &self,
        origin: &str,
        target: &ParsedHttpsUrl,
    ) -> Result<TcpStream, HttpClientError> {
        let resolved = match target.host.parse() {
            Ok(ip) => vec![SocketAddr::new(ip, target.port)],
            Err(_) => (self.config.resolver)(&target.host, target.port)
                .map_err(|err| HttpClientError::Connect(format!("dns error: {err}")))?,
        };
        // The connector sees the URI without the path (hyper's domain_as_uri).
        let url = format!("{origin}/");
        let plan = self.config.http.connect_plan(&url, resolved);
        let resolved = plan.addrs;
        if let Some(notice) = plan.override_notice {
            print!("{notice}");
            return dial_each(&resolved).await;
        }
        let v6 = resolved.first().is_some_and(SocketAddr::is_ipv6);
        let (first, second): (Vec<_>, Vec<_>) =
            resolved.into_iter().partition(|addr| addr.is_ipv6() == v6);
        if second.is_empty() {
            return dial_each(&first).await;
        }
        let first = dial_each(&first);
        tokio::pin!(first);
        if let Ok(result) = tokio::time::timeout(FALLBACK_DELAY, &mut first).await {
            return match result {
                Ok(stream) => Ok(stream),
                Err(_) => dial_each(&second).await,
            };
        }
        let second = dial_each(&second);
        tokio::pin!(second);
        // The first to end wins; if it failed, the other decides.
        let (ended, first_ended) = std::future::poll_fn(|cx| {
            if let std::task::Poll::Ready(result) = first.as_mut().poll(cx) {
                return std::task::Poll::Ready((result, true));
            }
            second.as_mut().poll(cx).map(|result| (result, false))
        })
        .await;
        match (ended, first_ended) {
            (Ok(stream), _) => Ok(stream),
            (Err(_), true) => second.await,
            (Err(_), false) => first.await,
        }
    }
}

/// Try the addresses in order and keep the last error.
async fn dial_each(addrs: &[SocketAddr]) -> Result<TcpStream, HttpClientError> {
    let mut failed = "Network unreachable".to_owned();
    for addr in addrs {
        // Rule of this build, not of #115. A name can resolve to a mix, so a
        // non-loopback address only rules itself out, not the rest.
        if !addr.ip().is_loopback() {
            failed = format!("{addr} is not a loopback address (offline build)");
            continue;
        }
        match TcpStream::connect(addr).await {
            Ok(stream) => return Ok(stream),
            Err(err) => failed = format!("tcp connect error: {err}"),
        }
    }
    Err(HttpClientError::Connect(failed))
}

/// Host as written in a URL, with the port when it is not the default one.
fn authority(https: bool, target: &ParsedHttpsUrl) -> String {
    let host = &target.host;
    let host = if host.contains(':') {
        format!("[{host}]")
    } else {
        host.clone()
    };
    match (https, target.port) {
        (true, 443) | (false, 80) => host,
        (_, port) => format!("{host}:{port}"),
    }
}

/// The bytes `0x2e7a850` writes for the request that `0x2ae7fd0` builds.
pub fn request_bytes(host: &str, path_and_query: &str, body: &str) -> Vec<u8> {
    let mut out = format!(
        "POST {path_and_query} HTTP/1.1\r\ncontent-type: application/json\r\nhost: {host}\r\n"
    );
    if !body.is_empty() {
        out += &format!("content-length: {}\r\n", body.len());
    }
    out += "\r\n";
    out += body;
    out.into_bytes()
}

trait Stream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Stream for T {}

#[derive(Clone, Copy)]
enum Framing {
    Length(u64),
    Chunked,
    Close,
}

struct Reply {
    stream: Box<dyn Stream>,
    buffer: Vec<u8>,
    at: usize,
}

impl Reply {
    async fn send(&mut self, request: &[u8]) -> Result<(), HttpClientError> {
        self.stream
            .write_all(request)
            .await
            .map_err(HttpClientError::Io)?;
        self.stream.flush().await.map_err(HttpClientError::Io)
    }

    /// Read more input; false at the end of the stream.
    async fn more(&mut self) -> io::Result<bool> {
        let mut block = [0; 8192];
        let read = match self.stream.read(&mut block).await {
            // OpenSSL reports a peer that leaves without close_notify this way.
            Err(err) if err.kind() == io::ErrorKind::UnexpectedEof => 0,
            other => other?,
        };
        self.buffer.extend_from_slice(&block[..read]);
        Ok(read > 0)
    }

    async fn head(&mut self) -> Result<(u16, Framing), HttpClientError> {
        loop {
            let end = loop {
                if let Some(end) = head_end(&self.buffer[self.at..]) {
                    break self.at + end;
                }
                if self.buffer.len() - self.at >= MAX_HEAD {
                    return Err(HttpClientError::Parse("message head is too large"));
                }
                if !self.more().await.map_err(HttpClientError::Io)? {
                    return Err(HttpClientError::Closed);
                }
            };
            let head = parse_head(&self.buffer[self.at..end]).map_err(HttpClientError::Parse)?;
            self.at = end;
            if let Some(head) = head {
                return Ok(head);
            }
        }
    }

    async fn byte(&mut self, end: &str) -> Result<u8, HttpClientError> {
        while self.at == self.buffer.len() {
            self.buffer.clear();
            self.at = 0;
            if !self
                .more()
                .await
                .map_err(|err| HttpClientError::Body(err.to_string()))?
            {
                return Err(HttpClientError::Body(end.to_owned()));
            }
        }
        self.at += 1;
        Ok(self.buffer[self.at - 1])
    }

    async fn take(&mut self, mut left: u64, out: &mut Vec<u8>) -> Result<(), HttpClientError> {
        while left > 0 {
            out.push(
                self.byte("end of file before message length reached")
                    .await?,
            );
            let count = usize::try_from(left - 1)
                .unwrap_or(usize::MAX)
                .min(self.buffer.len() - self.at);
            out.extend_from_slice(&self.buffer[self.at..self.at + count]);
            self.at += count;
            left -= 1 + count as u64;
        }
        Ok(())
    }

    async fn body(&mut self, framing: Framing) -> Result<Vec<u8>, HttpClientError> {
        let mut out = Vec::new();
        match framing {
            Framing::Length(length) => self.take(length, &mut out).await?,
            Framing::Close => {
                while self
                    .more()
                    .await
                    .map_err(|err| HttpClientError::Body(err.to_string()))?
                {}
                out.extend_from_slice(&self.buffer[self.at..]);
            }
            Framing::Chunked => loop {
                let size = self.chunk_size().await?;
                if size == 0 {
                    self.trailers().await?;
                    break;
                }
                self.take(size, &mut out).await?;
                self.expect(b'\r', "Invalid chunk body CR").await?;
                self.expect(b'\n', "Invalid chunk body LF").await?;
            },
        }
        Ok(out)
    }

    async fn expect(&mut self, byte: u8, otherwise: &str) -> Result<(), HttpClientError> {
        if self.byte("unexpected EOF during chunk size line").await? == byte {
            return Ok(());
        }
        Err(HttpClientError::Body(otherwise.to_owned()))
    }

    async fn chunk_size(&mut self) -> Result<u64, HttpClientError> {
        const EOF: &str = "unexpected EOF during chunk size line";
        let fail = |text: &str| Err(HttpClientError::Body(text.to_owned()));
        let (mut size, mut digits) = (0_u64, 0);
        let mut byte = self.byte(EOF).await?;
        while let Some(digit) = (byte as char).to_digit(16) {
            size = match size.checked_mul(16) {
                Some(size) => size + u64::from(digit),
                None => return fail("invalid chunk size: overflow"),
            };
            digits += 1;
            byte = self.byte(EOF).await?;
        }
        if digits == 0 {
            return fail("Invalid chunk size line: Invalid Size");
        }
        while matches!(byte, b' ' | b'\t') {
            byte = self.byte(EOF).await?;
        }
        if byte == b';' {
            while byte != b'\r' {
                if byte == b'\n' {
                    return fail("invalid chunk extension contains newline");
                }
                byte = self.byte(EOF).await?;
            }
        }
        if byte != b'\r' {
            return fail("Invalid chunk size linear white space");
        }
        self.expect(b'\n', "Invalid chunk size LF").await?;
        Ok(size)
    }

    /// Lines after the last chunk, up to an empty one.
    async fn trailers(&mut self) -> Result<(), HttpClientError> {
        const EOF: &str = "unexpected EOF during chunk size line";
        loop {
            let mut byte = self.byte(EOF).await?;
            if byte == b'\r' {
                return self.expect(b'\n', "Invalid chunk end LF").await;
            }
            while byte != b'\r' {
                byte = self.byte(EOF).await?;
            }
            self.expect(b'\n', "Invalid trailer end LF").await?;
        }
    }
}

/// Offset after the empty line that ends a head.
fn head_end(bytes: &[u8]) -> Option<usize> {
    let mut line = 0;
    for (at, _) in bytes.iter().enumerate().filter(|(_, byte)| **byte == b'\n') {
        if line > 0 && matches!(&bytes[line..at], b"" | b"\r") {
            return Some(at + 1);
        }
        line = at + 1;
    }
    None
}

/// The status and how the body is delimited; `None` for an interim (1xx) response.
fn parse_head(head: &[u8]) -> Result<Option<(u16, Framing)>, &'static str> {
    const LENGTH: &str = "invalid content-length parsed";
    const HEADER: &str = "invalid HTTP header parsed";
    let mut lines = head
        .split(|byte| *byte == b'\n')
        .map(|line| line.strip_suffix(b"\r").unwrap_or(line));
    let status = lines.next().unwrap_or_default();
    let http11 = match status.get(..9) {
        Some(b"HTTP/1.1 ") => true,
        Some(b"HTTP/1.0 ") => false,
        _ => return Err("invalid HTTP version parsed"),
    };
    let code = match &status[9..] {
        [a @ b'1'..=b'9', b @ b'0'..=b'9', c @ b'0'..=b'9']
        | [a @ b'1'..=b'9', b @ b'0'..=b'9', c @ b'0'..=b'9', b' ', ..] => [*a, *b, *c],
        _ => return Err("invalid HTTP status-code parsed"),
    };
    let (mut length, mut encoded, mut count) = (None, None, 0);
    for line in lines.take_while(|line| !line.is_empty()) {
        count += 1;
        if count > MAX_HEADERS {
            return Err("message head is too large");
        }
        let colon = line.iter().position(|byte| *byte == b':').ok_or(HEADER)?;
        let (name, value) = (&line[..colon], line[colon + 1..].trim_ascii());
        let token = |byte: &u8| byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(byte);
        if name.is_empty()
            || !name.iter().all(token)
            || value.iter().any(|b| b.is_ascii_control() && *b != b'\t')
        {
            return Err(HEADER);
        }
        if name.eq_ignore_ascii_case(b"transfer-encoding") {
            let last = value
                .rsplit(|byte| *byte == b',')
                .next()
                .unwrap_or_default();
            encoded = Some(last.trim_ascii().eq_ignore_ascii_case(b"chunked"));
        } else if name.eq_ignore_ascii_case(b"content-length") {
            for part in value.split(|byte| *byte == b',') {
                let part = std::str::from_utf8(part.trim_ascii()).map_err(|_| LENGTH)?;
                if part.is_empty() || !part.bytes().all(|byte| byte.is_ascii_digit()) {
                    return Err(LENGTH);
                }
                let part: u64 = part.parse().map_err(|_| LENGTH)?;
                if length.is_some_and(|length| length != part) {
                    return Err(LENGTH);
                }
                length = Some(part);
            }
        }
    }
    let status = code
        .iter()
        .fold(0, |n, digit| n * 10 + u16::from(digit - b'0'));
    let framing = match (&code, encoded, length) {
        (b"101" | b"204" | b"304", ..) => Framing::Length(0),
        ([b'1', ..], ..) => return Ok(None),
        (_, Some(_), _) if !http11 => return Err("unexpected transfer-encoding parsed"),
        (_, Some(true), _) => Framing::Chunked,
        (_, Some(false), _) | (_, None, None) => Framing::Close,
        (_, None, Some(length)) => Framing::Length(length),
    };
    Ok(Some((status, framing)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_non_loopback_address_does_not_block_a_later_loopback_one() {
        let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let loopback = listener.local_addr().unwrap();
        let public: SocketAddr = (Ipv4Addr::new(192, 0, 2, 1), loopback.port()).into();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        // The public address comes first, as a mixed resolver answer can.
        let stream = runtime.block_on(dial_each(&[public, loopback])).unwrap();
        assert_eq!(stream.peer_addr().unwrap(), loopback);
        // With no loopback address to fall back to, the refusal stays.
        let refused = runtime.block_on(dial_each(&[public])).unwrap_err();
        assert!(
            refused.to_string().contains("is not a loopback address"),
            "{refused}"
        );
    }
}
