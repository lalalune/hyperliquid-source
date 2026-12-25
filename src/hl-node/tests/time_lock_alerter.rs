#![cfg(target_os = "linux")]
#![forbid(unsafe_code)]
//! The visor time lock alerters of `hl-node` against a TLS server on localhost,
//! with a shell script in place of gpg. RE-012-i3927-time-lock-release-io.

use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{Receiver, channel};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use hl_node::http_client::HttpClientConfig;
use hl_node::http_server::http_get;
use hl_node::time_lock::{ReleaseServer, configured_server};
use hl_node::tls_client::HttpsConnectorConfig;
use node_runtime::Chain;
use node_runtime::time_lock::TimeLockIo;
use openssl::asn1::Asn1Time;
use openssl::hash::MessageDigest;
use openssl::nid::Nid;
use openssl::pkey::PKey;
use openssl::rsa::Rsa;
use openssl::ssl::{SslAcceptor, SslMethod};
use openssl::x509::extension::{BasicConstraints, SubjectAlternativeName};
use openssl::x509::{X509, X509Name};

const VISOR: &str = "visor_staging_NOT_READY_FOR_USE";
const PUBLISHER: &str = "validator-publisher/visor_staging_NOT_READY_FOR_USE";
/// Well formed, but signed by nobody.
const UNSIGNED: &str = r#"{"hvs":{"hyperliquid_index":2,"c":{"VisorMetadata":{"bh":"0x0000000000000000000000000000000000000000000000000000000000000000"}}},"a":[],"b":[]}"#;

struct Dir(PathBuf);

impl Dir {
    fn new(label: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("hl-time-lock-{label}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("bin")).unwrap();
        fs::create_dir(dir.join("tmp")).unwrap();
        // The signature of a file is `signed <its text>`.
        let gpg = dir.join("bin/gpg");
        let script = "#!/bin/sh\n[ $# = 3 ] && [ \"$1\" = --verify ] && [ \"$(cat \"$2\")\" = \"signed $(cat \"$3\")\" ] && exit 0\necho BAD signature >&2\nexit 1\n";
        fs::write(&gpg, script).unwrap();
        fs::set_permissions(&gpg, fs::Permissions::from_mode(0o755)).unwrap();
        Self(dir)
    }

    fn write(&self, path: &str, text: &str) {
        let path = self.0.join(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Answers per path, used up one by one. The last one stays.
type Files = Arc<Mutex<BTreeMap<String, Vec<(u16, String)>>>>;

struct Server {
    port: u16,
    root: Vec<u8>,
    files: Files,
    asked: Arc<Mutex<Vec<String>>>,
}

impl Server {
    fn start() -> Self {
        let key = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
        let mut name = X509Name::builder().unwrap();
        name.append_entry_by_nid(Nid::COMMONNAME, "localhost").unwrap();
        let name = name.build();
        let mut cert = X509::builder().unwrap();
        cert.set_version(2).unwrap();
        cert.set_subject_name(&name).unwrap();
        cert.set_issuer_name(&name).unwrap();
        cert.set_pubkey(&key).unwrap();
        cert.set_not_before(&Asn1Time::days_from_now(0).unwrap()).unwrap();
        cert.set_not_after(&Asn1Time::days_from_now(1).unwrap()).unwrap();
        cert.append_extension(BasicConstraints::new().critical().ca().build().unwrap()).unwrap();
        let names = SubjectAlternativeName::new().dns("localhost").build(&cert.x509v3_context(None, None)).unwrap();
        cert.append_extension(names).unwrap();
        cert.sign(&key, MessageDigest::sha256()).unwrap();
        let cert = cert.build();
        let mut acceptor = SslAcceptor::mozilla_intermediate(SslMethod::tls()).unwrap();
        acceptor.set_private_key(&key).unwrap();
        acceptor.set_certificate(&cert).unwrap();
        let acceptor = acceptor.build();

        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let files = Files::default();
        let asked = Arc::new(Mutex::new(Vec::new()));
        let (answers, log) = (files.clone(), asked.clone());
        thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = acceptor.accept(stream.unwrap()) else {
                    continue;
                };
                let mut head = Vec::new();
                let mut byte = [0];
                while !head.ends_with(b"\r\n\r\n") {
                    stream.read_exact(&mut byte).unwrap();
                    head.push(byte[0]);
                }
                let head = String::from_utf8(head).unwrap();
                assert!(head.contains(&format!("\r\nhost: localhost:{port}\r\n")), "{head}");
                let path = head.strip_prefix("GET /").unwrap().split(' ').next().unwrap().to_owned();
                let (status, body) = match answers.lock().unwrap().get_mut(&path) {
                    Some(list) if list.len() > 1 => list.remove(0),
                    Some(list) => list[0].clone(),
                    None => (404, "not found".to_owned()),
                };
                log.lock().unwrap().push(path);
                let _ = write!(stream, "HTTP/1.1 {status} X\r\ncontent-length: {}\r\n\r\n{body}", body.len());
                let _ = stream.shutdown();
            }
        });
        Self { port, root: cert.to_pem().unwrap(), files, asked }
    }

    fn put(&self, path: &str, body: &str) {
        self.answers(path, &[(200, body)]);
    }

    fn answers(&self, path: &str, list: &[(u16, &str)]) {
        let list = list.iter().map(|&(status, body)| (status, body.to_owned())).collect();
        self.files.lock().unwrap().insert(path.to_owned(), list);
    }

    fn url(&self) -> String {
        format!("https://localhost:{}", self.port)
    }

    fn asked(&self) -> Vec<String> {
        std::mem::take(&mut *self.asked.lock().unwrap())
    }

    /// Trusts this server and does not wait between attempts.
    fn client(&self, dir: &Dir) -> ReleaseServer {
        let config = HttpClientConfig {
            tls: HttpsConnectorConfig { extra_root_certs_pem: vec![self.root.clone()], ..Default::default() },
            ..Default::default()
        };
        let mut io = ReleaseServer::new(&self.url(), dir.0.to_str().unwrap(), config).unwrap();
        io.delays = [0.0; 3];
        io.gpg = dir.0.join("bin/gpg");
        io.temp_dir = dir.0.join("tmp");
        io
    }
}

fn stored(dir: &Dir) -> usize {
    fs::read_dir(dir.0.join("tmp")).unwrap().count()
}

#[test]
fn the_index_is_asked_four_times_and_an_error_status_is_a_failure() {
    let (dir, server) = (Dir::new("index"), Server::start());
    let mut io = server.client(&dir);
    let path = format!("{VISOR}/active");
    server.answers(&path, &[(503, "9"), (404, "9"), (500, "9"), (200, " 12\n")]);
    assert_eq!(io.latest_index(Chain::Testnet, VISOR), Ok(12));
    assert_eq!(server.asked(), vec![path.clone(); 4]);

    server.answers(&path, &[(404, "9")]);
    let error = io.latest_index(Chain::Testnet, VISOR).unwrap_err();
    assert_eq!(
        error,
        format!("sleep_retry retried latest_remote_index_{VISOR} for sleep times [0.0, 0.0, 0.0] last err the requested URL returned error: 404")
    );
    assert_eq!(server.asked().len(), 4);

    // What the text means is not retried, and curl without -L keeps the body of a redirect.
    server.put(&path, "twelve");
    assert_eq!(io.latest_index(Chain::Testnet, VISOR), Err("invalid digit found in string".into()));
    assert_eq!(server.asked().len(), 1);
    server.answers(&path, &[(302, "13")]);
    assert_eq!(io.latest_index(Chain::Testnet, VISOR), Ok(13));
}

#[test]
fn a_release_is_stored_only_while_it_is_checked() {
    let (dir, server) = (Dir::new("release"), Server::start());
    let mut io = server.client(&dir);
    let release = |name: &str| format!("{VISOR}/2/{name}");
    server.put(&release("visor_metadata.json"), UNSIGNED);
    server.put(&release("hl-visor"), "binary two");
    server.put(&release("hl-visor.asc"), "signed binary two\n");
    let found = io.verify_candidate(Chain::Testnet, VISOR, 2, 1).ok().expect("accepted");
    assert_eq!(found.binary_hash, node_hash("binary two"));
    assert!(!found.quorum_verified);
    let order = ["visor_metadata.json", "hl-visor", "hl-visor.asc"].map(release);
    assert_eq!(server.asked(), order);
    assert_eq!(stored(&dir), 2);
    io.discard_candidate();
    assert_eq!(stored(&dir), 0);

    // A signature of other bytes.
    server.put(&release("hl-visor"), "binary 2");
    let error = io.verify_candidate(Chain::Testnet, VISOR, 2, 1).err().unwrap();
    assert!(error.starts_with("failed to verify gpg signature: "), "{error}");
    assert!(error.ends_with("BAD signature"), "{error}");
    assert_eq!(stored(&dir), 0);
    server.asked();

    // No signature.
    server.answers(&release("hl-visor.asc"), &[(404, "")]);
    assert!(io.verify_candidate(Chain::Testnet, VISOR, 2, 1).is_err());
    assert_eq!(stored(&dir), 0);
    assert_eq!(server.asked().len(), 6);

    let error = io.verify_candidate(Chain::Testnet, VISOR, 2, 2).err().unwrap();
    assert_eq!(error, "download index did not increase: 2 <= 2");
    assert_eq!(server.asked(), [release("visor_metadata.json")]);
}

/// The binary of the publisher has no gpg signature.
#[test]
fn the_publisher_release_has_other_files() {
    let (dir, server) = (Dir::new("publisher"), Server::start());
    let mut io = server.client(&dir);
    server.put(&format!("{PUBLISHER}/5"), "publisher five");
    let found = io.verify_candidate(Chain::Testnet, PUBLISHER, 5, 0).ok().expect("accepted");
    assert_eq!((found.binary_hash, found.quorum_verified), (node_hash("publisher five"), false));
    let metadata = format!("{PUBLISHER}/5_metadata.json");
    assert_eq!(server.asked(), [vec![metadata; 4], vec![format!("{PUBLISHER}/5")]].concat());
    assert_eq!(stored(&dir), 1);
    drop(io);
    assert_eq!(stored(&dir), 0);
}

#[test]
fn an_unknown_certificate_and_an_outside_host_are_refused() {
    let (dir, server) = (Dir::new("refused"), Server::start());
    server.put(&format!("{VISOR}/active"), "1");
    let home = dir.0.to_str().unwrap();
    for (url, cause) in [
        (server.url(), "certificate verify failed"),
        ("https://binaries.example".to_owned(), "no lookup of binaries.example in this offline build"),
        ("https://192.0.2.1".to_owned(), "is not a loopback address"),
    ] {
        let mut io = ReleaseServer::new(&url, home, HttpClientConfig::default()).unwrap();
        io.delays = [0.0; 3];
        let error = io.latest_index(Chain::Testnet, VISOR).unwrap_err();
        assert!(error.contains(cause), "{error}");
    }
    assert!(server.asked().is_empty());
}

#[test]
fn both_files_have_to_ask_for_the_alerters() {
    let dir = Dir::new("switch");
    let home = dir.0.to_str().unwrap();
    let switch = "hyperliquid_data/spawn_visor_time_lock_alerter";
    let read = || configured_server(home);
    assert_eq!(read(), Ok(None));
    dir.write("api_secrets.json", r#"{"slack_key":"k","visor_remote":"https://localhost:1"}"#);
    assert_eq!(read(), Ok(None));
    for text in ["false", "", "1", "\"true\""] {
        dir.write(switch, text);
        assert_eq!(read(), Ok(None), "{text}");
    }
    dir.write(switch, "true\n");
    assert_eq!(read(), Ok(Some("https://localhost:1".to_owned())));
    for text in ["{}", r#"{"visor_remote":null,"slack_key":"k"}"#] {
        dir.write("api_secrets.json", text);
        assert_eq!(read(), Ok(None));
    }
    // The error names the place, not the value.
    dir.write("api_secrets.json", "{\"visor_remote\":\n [\"hidden\"]}");
    let error = read().unwrap_err();
    assert!(error.contains("invalid at line 2 column") && !error.contains("hidden"), "{error}");
    fs::remove_file(dir.0.join("api_secrets.json")).unwrap();
    assert_eq!(read(), Ok(None));
}

fn node_hash(text: &str) -> [u8; 32] {
    node115_consensus::nested_certificate::keccak::keccak256(text.as_bytes())
}

fn hex(hash: [u8; 32]) -> String {
    hash.iter().fold("0x".to_owned(), |text, byte| format!("{text}{byte:02x}"))
}

struct Node {
    child: Child,
    lines: Receiver<String>,
}

impl Node {
    fn start(dir: &Dir, server: &Server) -> Self {
        fs::write(dir.0.join("root.pem"), &server.root).unwrap();
        let mut child = Command::new(env!("CARGO_BIN_EXE_hl-node"))
            .current_dir(&dir.0)
            .env("HOME", &dir.0)
            .env("SSL_CERT_FILE", dir.0.join("root.pem"))
            .env("PATH", format!("{}:/usr/bin:/bin", dir.0.join("bin").display()))
            .args(["--chain", "Testnet", "run-non-validator", "--data-dir", "data", "--http-bind", "127.0.0.1:0"])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let (send, lines) = channel();
        let out: [Box<dyn Read + Send>; 2] =
            [Box::new(child.stdout.take().unwrap()), Box::new(child.stderr.take().unwrap())];
        for stream in out {
            let send = send.clone();
            thread::spawn(move || {
                for line in BufReader::new(stream).lines().map_while(Result::ok) {
                    let _ = send.send(line);
                }
            });
        }
        Self { child, lines }
    }

    fn until(&self, text: &str, seen: &mut Vec<String>) {
        while !seen.iter().any(|line| line.contains(text)) {
            match self.lines.recv_timeout(Duration::from_secs(60)) {
                Ok(line) => seen.push(line),
                Err(_) => panic!("{text:?} not printed; output:\n{}", seen.join("\n")),
            }
        }
    }

    fn serves(&self, seen: &mut Vec<String>) {
        self.until("serving: bind=", seen);
        let line = seen.iter().find(|line| line.contains("serving: bind=")).unwrap();
        let http = line.split("bind=").nth(1).unwrap().split(' ').next().unwrap();
        let http: SocketAddr = http.parse().unwrap();
        assert_eq!(http_get(http, "/health").unwrap().status_code, 200);
    }
}

impl Drop for Node {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn json(path: &Path) -> serde_json::Value {
    serde_json::from_str(&fs::read_to_string(path).unwrap()).unwrap()
}

/// One pass of both threads. The active visor is release 1, known for long and
/// verified by the operator. Release 2 is new. The active publisher visor is new too.
#[test]
fn a_node_records_new_releases_and_checks_the_active_one() {
    let (dir, server) = (Dir::new("node"), Server::start());
    let locks = dir.0.join("data/hyperliquid_data/visor_time_lock");
    let names = [("active", "2\n"), ("2/visor_metadata.json", UNSIGNED), ("2/hl-visor", "two"), ("2/hl-visor.asc", "signed two")];
    for (name, body) in names {
        server.put(&format!("{VISOR}/{name}"), body);
    }
    server.put("Testnet/hl-visor", "one");
    server.put(&format!("{PUBLISHER}/active"), "1");
    server.put(&format!("{PUBLISHER}/1_metadata.json"), UNSIGNED);
    server.put(&format!("{PUBLISHER}/1"), "publisher one");
    server.put("validator-publisher/visor", "publisher one");
    dir.write("data/hyperliquid_data/spawn_visor_time_lock_alerter", "true");
    dir.write("data/api_secrets.json", &format!(r#"{{"visor_remote":"{}"}}"#, server.url()));
    let known = format!(
        r#"{{"seen_time":"2025-01-02T03:04:05","binary_hash":"{}","socially_verified":true,"quorum_verified":false}}"#,
        hex(node_hash("one"))
    );
    dir.write("data/hyperliquid_data/visor_time_lock/1.json", &known);

    let node = Node::start(&dir, &server);
    let mut seen = Vec::new();
    node.serves(&mut seen);
    node.until("visor index to error: {2: ", &mut seen);
    node.until("visor index to error: {1: ", &mut seen);
    let has = |text: &str| assert!(seen.iter().any(|line| line.contains(text)), "{text:?} in\n{}", seen.join("\n"));
    has("invalid visor metadata: invalid signatures (a) @@ [index: 2]");
    has("invalid publisher visor metadata: invalid signatures (a) @@ [index: 1]");
    has("downloading new binary @@ [chain: Testnet] @ [binary_index: 2] @ [prev_downloaded_index: 1]");
    has("successfully verified time lock for active visor @@ [target: HlVisor] @ [active_index: 0] @ [new_active_index: 1]");
    has("[URGENT ERROR TO CIRCULATE WITH VALIDATORS] bad time lock for 0x");

    let record = json(&locks.join("2.json"));
    assert_eq!(record["binary_hash"], hex(node_hash("two")));
    assert_eq!((&record["socially_verified"], &record["quorum_verified"]), (&false.into(), &false.into()));
    assert_eq!(fs::read_to_string(locks.join("active")).unwrap(), "1");
    assert_eq!(fs::read_to_string(locks.join("1.json")).unwrap(), known);
    let publisher = dir.0.join("data/hyperliquid_data/publisher_visor_time_lock");
    assert_eq!(json(&publisher.join("1.json"))["binary_hash"], hex(node_hash("publisher one")));
    assert!(!publisher.join("active").exists());
    let (publisher, visor): (Vec<_>, Vec<_>) =
        server.asked().into_iter().partition(|path| path.starts_with("validator-publisher/"));
    let release = |name: &str| format!("{VISOR}/{name}");
    assert_eq!(
        visor,
        [release("active"), release("2/visor_metadata.json"), release("2/hl-visor"), release("2/hl-visor.asc"), "Testnet/hl-visor".into()]
    );
    assert_eq!(publisher.len(), 4);
}

/// Without both files the node asks nobody.
#[test]
fn a_node_that_is_not_configured_stays_off() {
    let server = Server::start();
    let secrets = format!(r#"{{"visor_remote":"{}"}}"#, server.url());
    let nodes = [("no-switch", None, Some(&*secrets)), ("switch-off", Some("false"), Some(&*secrets)), ("no-server", Some("true"), None)]
        .map(|(label, switch, secrets)| {
            let dir = Dir::new(label);
            if let Some(text) = switch {
                dir.write("data/hyperliquid_data/spawn_visor_time_lock_alerter", text);
            }
            if let Some(text) = secrets {
                dir.write("data/api_secrets.json", text);
            }
            let node = Node::start(&dir, &server);
            (dir, node, switch == Some("true"))
        });
    for (dir, node, told) in &nodes {
        let mut seen = Vec::new();
        node.serves(&mut seen);
        thread::sleep(Duration::from_millis(500));
        seen.extend(node.lines.try_iter());
        let line = "WARN time lock alerters not started: data/api_secrets.json has no visor_remote";
        assert_eq!(seen.iter().any(|seen| seen == line), *told, "{seen:?}");
        assert!(!dir.0.join("data/hyperliquid_data/visor_time_lock").exists());
    }
    assert!(server.asked().is_empty());
}

/// Settings that cannot be read end the start, as the unwrap of #115 does.
#[test]
fn a_node_with_broken_settings_does_not_start() {
    let (dir, server) = (Dir::new("broken"), Server::start());
    dir.write("data/hyperliquid_data/spawn_visor_time_lock_alerter", "true");
    dir.write("data/api_secrets.json", r#"{"visor_remote":"hidden""#);
    let mut node = Node::start(&dir, &server);
    let mut seen = Vec::new();
    node.until("api_secrets.json: invalid at line 1 column", &mut seen);
    assert!(!node.child.wait().unwrap().success());
    assert!(!seen.iter().any(|line| line.contains("hidden")));
}
