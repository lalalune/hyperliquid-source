//! The outgoing HTTP client against servers on 127.0.0.1 only. Certificates
//! are made here for each run (RE-012-i11360-https-client).
#![cfg(target_os = "linux")]
#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use hl_node::http_client::{HttpClient, HttpClientConfig, HttpClientError, request_bytes};
use hl_node::tls_client::HttpsConnectorConfig;
use openssl::asn1::Asn1Time;
use openssl::hash::MessageDigest;
use openssl::nid::Nid;
use openssl::pkey::{PKey, Private};
use openssl::rsa::Rsa;
use openssl::ssl::{NameType, SslAcceptor, SslMethod};
use openssl::x509::extension::{BasicConstraints, SubjectAlternativeName};
use openssl::x509::{X509, X509Name};

const HOST: &str = "api.hyperliquid.xyz";
const BODY: &str = r#"{"action":{"type":"noop"}}"#;

struct Issued {
    key: PKey<Private>,
    cert: X509,
    root: Vec<u8>,
}

fn certificate(issuer: Option<(&X509, &PKey<Private>)>, name: &str) -> (X509, PKey<Private>) {
    let key = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
    let mut subject = X509Name::builder().unwrap();
    subject.append_entry_by_nid(Nid::COMMONNAME, name).unwrap();
    let subject = subject.build();
    let mut cert = X509::builder().unwrap();
    cert.set_version(2).unwrap();
    cert.set_subject_name(&subject).unwrap();
    cert.set_issuer_name(issuer.map_or(&subject, |(cert, _)| cert.subject_name()))
        .unwrap();
    cert.set_pubkey(&key).unwrap();
    cert.set_not_before(&Asn1Time::days_from_now(0).unwrap())
        .unwrap();
    cert.set_not_after(&Asn1Time::days_from_now(1).unwrap())
        .unwrap();
    if issuer.is_none() {
        cert.append_extension(BasicConstraints::new().critical().ca().build().unwrap())
            .unwrap();
    } else {
        let names = SubjectAlternativeName::new()
            .dns(name)
            .build(&cert.x509v3_context(None, None))
            .unwrap();
        cert.append_extension(names).unwrap();
    }
    cert.sign(issuer.map_or(&key, |(_, key)| key), MessageDigest::sha256())
        .unwrap();
    (cert.build(), key)
}

fn issue(name: &str) -> Issued {
    let (root, root_key) = certificate(None, "loopback test root");
    let (cert, key) = certificate(Some((&root, &root_key)), name);
    Issued {
        key,
        cert,
        root: root.to_pem().unwrap(),
    }
}

/// One request: its bytes and, for TLS, the server name that was asked for.
type Seen = (Vec<u8>, Option<String>);

fn read_request(stream: &mut impl Read) -> Vec<u8> {
    let mut seen = Vec::new();
    let mut byte = [0];
    while !seen.ends_with(b"\r\n\r\n") {
        stream.read_exact(&mut byte).unwrap();
        seen.push(byte[0]);
    }
    let head = String::from_utf8(seen.clone()).unwrap();
    let length = head
        .lines()
        .find_map(|line| line.strip_prefix("content-length: "));
    let mut body = vec![0; length.map_or(0, |length| length.parse().unwrap())];
    stream.read_exact(&mut body).unwrap();
    seen.extend(body);
    seen
}

/// Answer one connection with `reply`, then close it after `hold`.
fn serve(
    tls: Option<&Issued>,
    reply: &[u8],
    hold: Duration,
) -> (SocketAddr, JoinHandle<Option<Seen>>) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let addr = listener.local_addr().unwrap();
    let acceptor = tls.map(|issued| {
        let mut acceptor = SslAcceptor::mozilla_intermediate(SslMethod::tls()).unwrap();
        acceptor.set_private_key(&issued.key).unwrap();
        acceptor.set_certificate(&issued.cert).unwrap();
        acceptor.build()
    });
    let reply = reply.to_vec();
    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let Some(acceptor) = acceptor else {
            let seen = read_request(&mut stream);
            stream.write_all(&reply).unwrap();
            thread::sleep(hold);
            return Some((seen, None));
        };
        let mut stream = acceptor.accept(stream).ok()?;
        let name = stream
            .ssl()
            .servername(NameType::HOST_NAME)
            .map(str::to_owned);
        let seen = read_request(&mut stream);
        stream.write_all(&reply).unwrap();
        thread::sleep(hold);
        let _ = stream.shutdown();
        Some((seen, name))
    });
    (addr, server)
}

/// Trusts `root`; resolves every name to 127.0.0.1 and records the lookups.
fn config(root: Option<&Issued>) -> (HttpClientConfig, Arc<Mutex<Vec<String>>>) {
    let lookups = Arc::new(Mutex::new(Vec::new()));
    let seen = lookups.clone();
    let config = HttpClientConfig {
        tls: HttpsConnectorConfig {
            extra_root_certs_pem: root.map(|issued| issued.root.clone()).into_iter().collect(),
            ..Default::default()
        },
        resolver: Arc::new(move |host, port| {
            seen.lock().unwrap().push(format!("{host}:{port}"));
            Ok(vec![(Ipv4Addr::LOCALHOST, port).into()])
        }),
        ..Default::default()
    };
    (config, lookups)
}

fn post(config: HttpClientConfig, url: &str) -> Result<String, HttpClientError> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(HttpClient::new(config).unwrap().post_json(url, BODY))
}

fn ok(body: &str) -> Vec<u8> {
    format!(
        "HTTP/1.1 200 OK\r\ncontent-length: {}\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

/// The request bytes #115 produces, from the packet's retained vectors.
#[test]
fn request_bytes_match_node115() {
    let rows = include_str!("../../../research/work-items/RE-012-i11360-https-client/requests.tsv");
    let mut checked = 0;
    for row in rows.lines().skip(1) {
        let [_, _, host, path, body, head] = row.split('\t').collect::<Vec<_>>()[..] else {
            panic!("{row}")
        };
        let head = head.replace("\\r", "\r").replace("\\n", "\n");
        assert_eq!(
            String::from_utf8(request_bytes(host, path, body)).unwrap(),
            head + body,
            "{row}"
        );
        checked += 1;
    }
    assert!(checked >= 8);
}

#[test]
fn an_override_sends_a_public_url_to_the_loopback_tls_server() {
    let issued = issue(HOST);
    let (addr, server) = serve(Some(&issued), &ok(r#"{"status":"ok"}"#), Duration::ZERO);
    let (mut config, lookups) = config(Some(&issued));
    config.http.set_url_to_socket_addr(Some(BTreeMap::from([
        (HOST.to_owned(), addr),
        ("rpc.hyperliquid.xyz".to_owned(), ([127, 0, 0, 1], 1).into()),
    ])));
    assert_eq!(
        post(config, "https://api.hyperliquid.xyz/exchange").unwrap(),
        r#"{"status":"ok"}"#
    );
    let (seen, name) = server.join().unwrap().unwrap();
    assert_eq!(seen, request_bytes(HOST, "/exchange", BODY));
    assert_eq!(name.as_deref(), Some(HOST));
    // The name is looked up although the override decides the address.
    assert_eq!(*lookups.lock().unwrap(), ["api.hyperliquid.xyz:443"]);
}

#[test]
fn the_override_does_not_replace_a_failed_lookup() {
    let (mut config, _) = config(None);
    config.resolver = HttpClientConfig::default().resolver;
    config.http.set_url_to_socket_addr(Some(BTreeMap::from([(
        HOST.to_owned(),
        ([127, 0, 0, 1], 1).into(),
    )])));
    let err = post(config, "https://api.hyperliquid.xyz/exchange")
        .unwrap_err()
        .to_string();
    assert_eq!(
        err,
        "error trying to connect: dns error: no lookup of api.hyperliquid.xyz in this offline build"
    );
}

#[test]
fn two_matching_patterns_panic_and_the_path_is_not_matched() {
    let addr: SocketAddr = ([127, 0, 0, 1], 7).into();
    let map = |keys: &[&str]| {
        keys.iter()
            .map(|key| ((*key).to_owned(), addr))
            .collect::<BTreeMap<_, _>>()
    };
    let mut two = config(None).0;
    two.http.set_url_to_socket_addr(Some(map(&["api", "xyz"])));
    let call = AssertUnwindSafe(|| post(two, "https://api.hyperliquid.xyz/exchange"));
    let panic = catch_unwind(call).unwrap_err();
    assert_eq!(
        panic.downcast_ref::<String>().unwrap(),
        "two matching urls Some(\"api\") xyz Some({\"api\": 127.0.0.1:7, \"xyz\": 127.0.0.1:7})"
    );

    // A pattern in the path does not count: the URL's own port is used.
    let (server_addr, server) = serve(None, &ok("own port"), Duration::ZERO);
    let (mut config, _) = config(None);
    config.http.set_url_to_socket_addr(Some(map(&["exchange"])));
    assert_eq!(
        post(
            config,
            &format!("http://localhost:{}/exchange", server_addr.port())
        )
        .unwrap(),
        "own port"
    );
    let expected = request_bytes(
        &format!("localhost:{}", server_addr.port()),
        "/exchange",
        BODY,
    );
    assert_eq!(server.join().unwrap().unwrap().0, expected);
}

#[test]
fn certificates_are_checked_against_name_and_root() {
    let issued = issue(HOST);
    // Wrong name, then a root that the client does not know.
    for (host, root) in [("rpc.hyperliquid.xyz", Some(&issued)), (HOST, None)] {
        let (addr, server) = serve(Some(&issued), &ok(""), Duration::ZERO);
        let (config, _) = config(root);
        let err = post(config, &format!("https://{host}:{}/exchange", addr.port())).unwrap_err();
        assert!(matches!(err, HttpClientError::Tls(_)), "{host}: {err}");
        assert!(
            err.to_string().contains("certificate verify failed"),
            "{err}"
        );
        assert_eq!(server.join().unwrap(), None, "no request may be sent");
    }
}

#[test]
fn only_loopback_addresses_are_dialled() {
    let outside: SocketAddr = ([192, 0, 2, 1], 443).into();
    let mut by_override = config(None).0;
    by_override
        .http
        .set_url_to_socket_addr(Some(BTreeMap::from([(HOST.to_owned(), outside)])));
    let mut by_lookup = config(None).0;
    by_lookup.resolver = Arc::new(move |_, _| Ok(vec![outside]));
    for config in [by_override, by_lookup] {
        let err = post(config, "https://api.hyperliquid.xyz/exchange")
            .unwrap_err()
            .to_string();
        assert_eq!(
            err,
            "error trying to connect: 192.0.2.1:443 is not a loopback address (offline build)"
        );
    }
}

#[test]
fn replies_are_read_by_length_chunks_or_close_and_the_status_is_ignored() {
    let many = |count| format!("HTTP/1.1 200 OK\r\n{}\r\n", "a: b\r\n".repeat(count));
    let body = |cause: &str| Err(format!("error reading a body from connection: {cause}"));
    let head = |text: &str| Err(text.to_owned());
    let cases: Vec<(String, Result<String, String>)> = vec![
        ("HTTP/1.1 500 Oops\r\ncontent-length: 4\r\n\r\nbad!ignored".into(), Ok("bad!".into())),
        ("HTTP/1.1 200\r\ncontent-length: 2, 2\r\n\r\nok".into(), Ok("ok".into())),
        ("HTTP/1.0 200 OK\r\n\r\nuntil close".into(), Ok("until close".into())),
        ("HTTP/1.1 200 OK\ncontent-length: 2\n\nok".into(), Ok("ok".into())),
        ("HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok".into(), Ok("ok".into())),
        ("HTTP/1.1 204 No Content\r\ncontent-length: 5\r\n\r\n".into(), Ok(String::new())),
        (
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, Chunked\r\ncontent-length: 1\r\n\r\n4 \r\nWiki\r\nA;x=y\r\npedia in ch\r\n0\r\nt: v\r\n\r\n"
                .into(),
            body("Invalid chunk body CR"),
        ),
        (
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: Chunked\r\n\r\n4 \r\nWiki\r\nA;x=y\r\npedia in c\r\n0\r\nt: v\r\n\r\n".into(),
            Ok("Wikipedia in c".into()),
        ),
        (many(100), Ok(String::new())),
        (many(101), head("message head is too large")),
        ("HTTP/1.1 200 OK\r\ncontent-length: 9\r\n\r\nshort".into(), body("end of file before message length reached")),
        ("HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n4\r\nWi".into(), body("end of file before message length reached")),
        ("HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n4".into(), body("unexpected EOF during chunk size line")),
        ("HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\nx\r\n".into(), body("Invalid chunk size line: Invalid Size")),
        (
            "HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n10000000000000000\r\n".into(),
            body("invalid chunk size: overflow"),
        ),
        ("HTTP/1.1 200 OK\r\ncontent-length: 1, 2\r\n\r\nok".into(), head("invalid content-length parsed")),
        ("HTTP/1.1 200 OK\r\ncontent-length: +2\r\n\r\nok".into(), head("invalid content-length parsed")),
        ("HTTP/1.0 200 OK\r\ntransfer-encoding: chunked\r\n\r\n".into(), head("unexpected transfer-encoding parsed")),
        ("HTTP/2.0 200 OK\r\n\r\n".into(), head("invalid HTTP version parsed")),
        ("HTTP/1.1 20x OK\r\n\r\n".into(), head("invalid HTTP status-code parsed")),
        ("HTTP/1.1 200 OK\r\nbad header: x\r\n\r\n".into(), head("invalid HTTP header parsed")),
        ("HTTP/1.1 200 OK\r\ncontent-le".into(), head("connection closed before message completed")),
        (String::new(), head("connection closed before message completed")),
    ];
    for (reply, expected) in cases {
        let (addr, server) = serve(None, reply.as_bytes(), Duration::ZERO);
        let result = post(
            config(None).0,
            &format!("http://127.0.0.1:{}/exchange", addr.port()),
        );
        assert_eq!(result.map_err(|err| err.to_string()), expected, "{reply:?}");
        server.join().unwrap();
    }
    let (addr, server) = serve(
        None,
        b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\n\xffa",
        Duration::ZERO,
    );
    let text = post(
        config(None).0,
        &format!("http://127.0.0.1:{}/", addr.port()),
    )
    .unwrap();
    assert_eq!(text, "\u{fffd}a");
    server.join().unwrap();
}

#[test]
fn head_and_body_have_separate_time_limits() {
    for (reply, context) in [
        (&b""[..], "http_send_request_raw"),
        (
            &b"HTTP/1.1 200 OK\r\ncontent-length: 5\r\n\r\nab"[..],
            "http_read_body",
        ),
    ] {
        let (addr, server) = serve(None, reply, Duration::from_millis(900));
        let (mut config, _) = config(None);
        assert_eq!(config.timeout, Duration::from_secs(10));
        config.timeout = Duration::from_millis(300);
        let started = Instant::now();
        let err = post(
            config,
            &format!("http://127.0.0.1:{}/exchange", addr.port()),
        )
        .unwrap_err()
        .to_string();
        assert_eq!(
            err,
            format!(
                "lu::timeout {context}:http://127.0.0.1:{}: deadline has elapsed",
                addr.port()
            )
        );
        assert!(started.elapsed() >= Duration::from_millis(300));
        server.join().unwrap();
    }
}

#[test]
fn the_second_address_family_is_tried_when_the_first_fails() {
    // localhost resolves to ::1 first; the server listens on 127.0.0.1 only.
    let (addr, server) = serve(None, &ok("v4"), Duration::ZERO);
    let (mut config, _) = config(None);
    config.resolver = HttpClientConfig::default().resolver;
    assert_eq!(
        post(
            config,
            &format!("http://localhost:{}/exchange", addr.port())
        )
        .unwrap(),
        "v4"
    );
    server.join().unwrap();

    let closed = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .unwrap()
        .local_addr()
        .unwrap();
    let err = post(
        self::config(None).0,
        &format!("http://127.0.0.1:{}/", closed.port()),
    )
    .unwrap_err()
    .to_string();
    assert_eq!(
        err,
        "error trying to connect: tcp connect error: Connection refused (os error 111)"
    );
}
