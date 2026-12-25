//! The two time lock alerters of #115 (`{target} time lock alerter`, launcher
//! `0x5a69e60`, worker `0x5a35f50`): every ten minutes they look for new visor
//! releases on the binaries server, record when each was first seen, and warn
//! when the active visor was not public for three days.
//!
//! The rules are in `node_runtime::time_lock`. This file is their access to the
//! server, to gpg and to the disk. #115 runs shell commands for that:
//! - `curl -fsS --max-time 300` with waits of 1, 3 and 10 s after failures
//!   (`0x1535930`, `0x1535e50`, `0x1535d50`), here [`HttpClient::download`];
//! - `gpg --verify <binary>.asc <binary>` with the same waits (`0x15a18e2`), here
//!   the same program without a shell. It accepts every key of the key ring.
//!
//! Two rules of this build, not of #115:
//! - #115 starts the threads on Mainnet under `run-validator` by default, with
//!   `https://binaries.hyperliquid.xyz` as server. Here they start only if
//!   `hyperliquid_data/spawn_visor_time_lock_alerter` holds `true` and
//!   `api_secrets.json` has a `visor_remote` ([`configured_server`]).
//! - The HTTP client opens loopback connections only, so the server, or a proxy
//!   to it, has to run on this machine.
//!
//! No downloaded byte is executed. Evidence:
//! research/work-items/RE-012-i3927-time-lock-release-io.

use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::{self, Command, Stdio};
use std::sync::LazyLock;
use std::thread;
use std::time::Duration;

use action_wire::recover::recover_address;
use global_constants::ChainName;
use node_runtime::{Chain, NodeError};
use node_runtime::time_lock::{TimeLockAlerter, TimeLockIo, VerifiedCandidate, VisorKind};
use node115_base::daily_liner::is_file;
use node115_base::file_read::Document;
use node115_base::limited_display::LimitedDisplay;
use node115_base::sleep_retry::sleep_retry;
use node115_base::time::utc_now;
use node115_base::{registration, settings, supervision};
use node115_consensus::{RecoveryContext, verification_primitives};
use node115_db::db_home::publish::{Staging, execute};
use node115_consensus::nested_certificate::keccak::keccak256;
use serde::Deserialize;

use crate::http_client::{HttpClient, HttpClientConfig};
use crate::live_stream::random_word;

/// The doubles at `0x466aa8` and, for gpg, at `0x468ac0`.
pub const RETRY_DELAYS: [f64; 3] = [1.0, 3.0, 10.0];
/// `--connect-timeout` of the binaries and their signatures. The index and the
/// metadata are requested without one.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

fn warn(message: String) {
    eprintln!("WARN {message}");
}

/// The server the operator chose, or `None` if the alerters stay off.
pub fn configured_server(home: &str) -> Result<Option<String>, String> {
    /// The other fields of #115's `ApiSecrets` are not used here.
    #[derive(Default, Deserialize)]
    #[serde(default)]
    struct ApiSecrets {
        visor_remote: Option<String>,
    }

    let switch = format!("{home}/hyperliquid_data/spawn_visor_time_lock_alerter");
    let on = is_file(&switch)
        && fs::read_to_string(&switch)
            .is_ok_and(|text| serde_json::from_str::<bool>(&text).is_ok_and(|on| on));
    if !on {
        return Ok(None);
    }
    let path = format!("{home}/api_secrets.json");
    let home = home.to_owned();
    let secrets = settings::read_optional(&path, || &home, |document| {
        let Document::Text(text) = document else {
            return Err(io::Error::other("not a text file").into());
        };
        // The message of serde_json can quote a value, and these are secrets.
        serde_json::from_str::<ApiSecrets>(&text).map_err(|e| {
            io::Error::other(format!("invalid at line {} column {}", e.line(), e.column())).into()
        })
    })
    .map_err(|e| format!("{path}: {e}"))?;
    let server = secrets.unwrap_or_default().visor_remote;
    if server.is_none() {
        warn(format!("time lock alerters not started: {path} has no visor_remote"));
    }
    Ok(server)
}

/// Start the two threads if the operator configured them. Requires a Tokio
/// runtime with timers. As in #115, the end of a thread ends the node.
pub(crate) fn spawn(data_dir: &Path, chain: ChainName, validator: bool) -> Result<(), String> {
    let home = data_dir.to_string_lossy().into_owned();
    let Some(server) = configured_server(&home)? else {
        return Ok(());
    };
    let mut started = Ok(());
    // The run mode byte (RE-012-i3927-poller-mode-partition).
    let mode = if validator { 1 } else { 2 };
    TimeLockAlerter::launch(&home, chain.into(), mode, warn, |name, task| {
        let mut io = match ReleaseServer::new(&server, &home, HttpClientConfig::default()) {
            Ok(io) => io,
            Err(error) => {
                started = Err(format!("cannot start {name}: {error}"));
                return;
            }
        };
        let (home, server) = (home.clone(), server.clone());
        supervision::spawn_thread(
            &name,
            Box::new(move || task.run(&home, Some(&server), &mut io, utc_now, thread::sleep)),
            |message| eprintln!("WARN {message}"),
            |code| process::exit(code),
        );
    });
    started
}

/// Removes the file when dropped (`0x1502b80`).
struct TempFile(PathBuf);

impl TempFile {
    /// The name in `/tmp` must be new, so no link of another user is followed.
    fn create(path: PathBuf, bytes: &[u8]) -> io::Result<Self> {
        let mut file = OpenOptions::new().write(true).create_new(true).mode(0o600).open(&path)?;
        let created = Self(path);
        file.write_all(bytes)?;
        Ok(created)
    }
}

impl Drop for TempFile {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

/// The releases below one server address.
pub struct ReleaseServer {
    server: String,
    home: String,
    http: HttpClient,
    runtime: tokio::runtime::Runtime,
    candidate: Vec<TempFile>,
    /// Waits after failed attempts.
    pub delays: [f64; 3],
    /// The program that checks signatures.
    pub gpg: PathBuf,
    /// Where a binary is stored while gpg reads it.
    pub temp_dir: PathBuf,
}

impl ReleaseServer {
    pub fn new(server: &str, home: &str, http: HttpClientConfig) -> Result<Self, String> {
        Ok(Self {
            server: server.to_owned(),
            home: home.to_owned(),
            http: HttpClient::new(http).map_err(|e| e.to_string())?,
            runtime: tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|e| e.to_string())?,
            candidate: Vec::new(),
            delays: RETRY_DELAYS,
            gpg: "gpg".into(),
            temp_dir: "/tmp".into(),
        })
    }

    fn url(&self, path: &str) -> String {
        format!("{}/{path}", self.server)
    }

    /// `0x1535e50`: the output must be text, and a failure of that is retried too.
    fn text(&self, label: &str, path: &str) -> Result<String, String> {
        let url = self.url(path);
        let attempt = || Ok(String::from_utf8(self.runtime.block_on(self.http.download(&url, None))?)?);
        sleep_retry(attempt, label, Some(&self.delays)).map_err(|e| e.to_string())
    }

    /// `0x15a3800`.
    fn binary(&self, url: &str) -> Result<Vec<u8>, String> {
        let attempt = || Ok(self.runtime.block_on(self.http.download(url, Some(CONNECT_TIMEOUT)))?);
        sleep_retry(attempt, "shell::wait_retry", Some(&self.delays)).map_err(|e| e.to_string())
    }

    fn verify_signature(&self, signature: &Path, file: &Path) -> Result<(), String> {
        let attempt = || {
            let gpg = Command::new(&self.gpg)
                .arg("--verify")
                .args([signature, file])
                .stdin(Stdio::null())
                .output()?;
            if gpg.status.success() {
                return Ok(());
            }
            let said = String::from_utf8_lossy(&gpg.stderr);
            Err(io::Error::other(format!("{}: {}", gpg.status, said.trim())).into())
        };
        sleep_retry(attempt, "shell::wait_retry", Some(&self.delays))
            .map_err(|e| format!("failed to verify gpg signature: {e}"))
    }

    /// `0x15a20a0`: the hash that the signed metadata of a release names.
    fn metadata_hash(&self, kind: VisorKind, chain: Chain, path: &str, index: u64) -> Result<[u8; 32], String> {
        static CURVE: LazyLock<RecoveryContext> = LazyLock::new(|| verification_primitives().curve);
        let text = self.text("download_signed_indexed_upload", path)?;
        kind.metadata_hash(&text, chain, index, |signature, digest| {
            recover_address(&*CURVE, &signature.to_bytes(), digest).ok()
        })
        .map_err(|error| match error {
            NodeError::Config(text) => text,
            other => other.to_string(),
        })
    }
}

impl TimeLockIo for ReleaseServer {
    /// `0x15880c0`.
    fn latest_index(&mut self, _chain: Chain, staging: &str) -> Result<u64, String> {
        let label = format!("latest_remote_index_{staging}");
        let text = self.text(&label, &format!("{staging}/active"))?;
        text.trim().parse().map_err(|e: std::num::ParseIntError| e.to_string())
    }

    /// `0x15a20a0`, then `0x15a12e0`. Metadata that is missing or not signed by
    /// the chain's signers only costs the release its quorum flag.
    fn verify_candidate(
        &mut self,
        chain: Chain,
        staging: &str,
        index: u64,
        previous_index: u64,
    ) -> Result<VerifiedCandidate, String> {
        let kind = VisorKind::of_staging(staging).ok_or("unknown release directory")?;
        let files = kind.release_files(index);
        let expected = self
            .metadata_hash(kind, chain, &files.metadata, index)
            .map_err(|error| {
                let what = match kind {
                    VisorKind::HlVisor => "visor",
                    VisorKind::PublisherVisor => "publisher visor",
                };
                let message = format_args!("invalid {what} metadata: {error}");
                self.warn(format!("{} @@ [index: {index}]", LimitedDisplay(message)));
            })
            .ok();
        if index <= previous_index {
            return Err(format!("download index did not increase: {index} <= {previous_index}"));
        }
        self.warn(format!(
            "downloading new binary @@ [chain: {}] @ [binary_index: {index}] @ [prev_downloaded_index: {previous_index}]",
            chain.as_str()
        ));
        let url = self.url(&files.binary);
        let failed = |e| format!("failed to download: {e}");
        let bytes = self.binary(&url).map_err(failed)?;
        let name = registration::generated_name(random_word() as u32, utc_now());
        let path = self.temp_dir.join(format!("binary_download_{name}.unverified"));
        let signature_path = self.temp_dir.join(format!("binary_download_{name}.unverified.asc"));
        let mut stored = vec![TempFile::create(path, &bytes).map_err(|e| failed(e.to_string()))?];
        if files.signed {
            let signature = self.binary(&format!("{url}.asc"))?;
            stored.push(TempFile::create(signature_path, &signature).map_err(|e| e.to_string())?);
            self.verify_signature(&stored[1].0, &stored[0].0)?;
        }
        let binary_hash = keccak256(&bytes);
        if expected.is_some_and(|expected| expected != binary_hash) {
            return Err("binary hash mismatch".into());
        }
        self.candidate = stored;
        Ok(VerifiedCandidate {
            binary_hash,
            quorum_verified: expected.is_some(),
        })
    }

    fn discard_candidate(&mut self) {
        self.candidate.clear();
    }

    /// #115 has curl write `destination` and reads it back. Nothing else reads
    /// that file, so the bytes stay in memory here.
    fn active_binary(&mut self, url: &str, _destination: &str) -> Result<Vec<u8>, String> {
        self.binary(url)
    }

    /// `0x15024a0`.
    fn save(&mut self, path: &str, text: &str) -> Result<(), String> {
        Staging::new(self.home.as_str())
            .write_bytes_to_file(text.as_bytes(), Path::new(path), &mut execute)
            .map_err(|e| e.to_string())
    }

    fn warn(&mut self, message: String) {
        warn(message);
    }

    fn log_verified(&mut self, timestamp: &str, message: String) {
        println!("{timestamp} {message}");
    }
}
