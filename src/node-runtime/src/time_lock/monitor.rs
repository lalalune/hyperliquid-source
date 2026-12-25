//! The repeating alerter in node #115 at 0x5a35f50.
use std::{fmt, time::Duration};

use chrono::{NaiveDateTime, TimeDelta};
use node115_base::{
    file_read::{Document, read_document},
    l1_map::L1Map,
    limited_display::LimitedDisplay,
};
use node115_nested_certificate_decision::keccak::keccak256;
use serde::{Deserialize, Serialize};

use super::{TimeLockAlerter, VisorKind, time_lock_indices};
use crate::Chain;

/// JSON layout at 0x51ae690. Older three-field records default to no quorum.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VisorTimeLock {
    pub seen_time: NaiveDateTime,
    #[serde(with = "hash")]
    pub binary_hash: [u8; 32],
    pub socially_verified: bool,
    #[serde(default)]
    pub quorum_verified: bool,
}

pub(super) mod hash {
    use serde::{Deserialize, Deserializer, Serializer, de::Error};

    pub fn serialize<S: Serializer>(value: &[u8; 32], serializer: S) -> Result<S::Ok, S::Error> {
        use std::fmt::Write;
        let mut hex = String::with_capacity(66);
        hex.push_str("0x");
        for byte in value {
            write!(hex, "{byte:02x}").unwrap();
        }
        serializer.serialize_str(&hex)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; 32], D::Error> {
        let text = String::deserialize(d)?;
        let hex = text.strip_prefix("0x").unwrap_or(&text);
        if hex.len() != 64 {
            return Err(D::Error::custom("expected 64 hex digits"));
        }
        // 0x4ef71b0 checks the original length. 0x2eabce0 then ignores
        // JSON whitespace inside that width, leaving the unused tail zero.
        let mut value = [0; 32];
        let mut digits = 0;
        for b in hex.bytes() {
            let n = match b {
                b'0'..=b'9' => b - b'0',
                b'a'..=b'f' => b - b'a' + 10,
                b'A'..=b'F' => b - b'A' + 10,
                b' ' | b'\t' | b'\r' | b'\n' => continue,
                _ => return Err(D::Error::custom("invalid hex digit")),
            };
            let slot = &mut value[digits / 2];
            *slot = (*slot << 4) | n;
            digits += 1;
        }
        if digits % 2 == 1 {
            value[digits / 2] = 0;
        }
        Ok(value)
    }
}

/// Success projection of 0x15a12e0, before the alerter stamps the local time.
pub struct VerifiedCandidate {
    pub binary_hash: [u8; 32],
    pub quorum_verified: bool,
}

/// Boundaries outside the alerter. The adapter owns staging, verification
/// and cleanup of downloaded files. No downloaded bytes are executed.
pub trait TimeLockIo {
    fn latest_index(&mut self, chain: Chain, staging: &str) -> Result<u64, String>;
    fn verify_candidate(
        &mut self,
        chain: Chain,
        staging: &str,
        index: u64,
        previous_index: u64,
    ) -> Result<VerifiedCandidate, String>;
    /// Release the verified candidate's temporary files after either save outcome.
    fn discard_candidate(&mut self);
    /// Complete the download, including retries, and read the monitoring copy.
    fn active_binary(&mut self, url: &str, destination: &str) -> Result<Vec<u8>, String>;
    /// Publish the provided text through a temporary file at the supplied destination.
    fn save(&mut self, path: &str, text: &str) -> Result<(), String>;
    fn warn(&mut self, message: String);
    /// The success line goes directly to the timestamped output stream.
    fn log_verified(&mut self, timestamp: &str, message: String);
}

impl VisorKind {
    fn active(self, chain: Chain, base: Option<&str>) -> (String, &'static str) {
        let base = base.unwrap_or(match chain {
            Chain::Local | Chain::Sandbox => "dummy-url",
            Chain::Testnet => "https://binaries.hyperliquid-testnet.xyz",
            Chain::Mainnet => "https://binaries.hyperliquid.xyz",
        });
        match self {
            VisorKind::HlVisor => (
                format!("{base}/{}/hl-visor", chain.as_str()),
                "/tmp/hl-visor-monitoring",
            ),
            VisorKind::PublisherVisor => (
                format!("{base}/validator-publisher/visor"),
                "/tmp/publisher-visor-monitoring",
            ),
        }
    }

    fn path(self, root: &str, index: u64, io: &mut impl TimeLockIo) -> String {
        let dir = self.directory(root, &mut |s| io.warn(s));
        format!("{dir}/{index}.json")
    }

    fn indices(self, root: &str, io: &mut impl TimeLockIo) -> Result<Vec<u64>, String> {
        let dir = self.directory(root, &mut |s| io.warn(s));
        time_lock_indices(&dir).map_err(|e| e.to_string())
    }
}

struct BriefHash([u8; 32]);

impl fmt::Display for BriefHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let h = self.0;
        write!(f, "0x{:02x}{:02x}…{:02x}{:02x}", h[0], h[1], h[30], h[31])
    }
}

impl VisorTimeLock {
    fn load(path: &str) -> Result<Self, String> {
        let Document::Text(text) = read_document(path.to_owned()).map_err(|e| e.to_string())?
        else {
            unreachable!("time lock paths end in .json")
        };
        serde_json::from_str(&text).map_err(|e| e.to_string())
    }

    fn check(&self, now: NaiveDateTime) -> Result<(), String> {
        if self.quorum_verified {
            return Ok(());
        }
        let hash = BriefHash(self.binary_hash);
        let deadline = self
            .seen_time
            .checked_add_signed(TimeDelta::days(3))
            .unwrap_or(NaiveDateTime::MAX);
        if now < deadline {
            return Err(format!("bad time lock for {hash}: {}", self.seen_time));
        }
        if !self.socially_verified {
            return Err(format!("active binary not socially verified: {hash}"));
        }
        Ok(())
    }
}

struct Issues(L1Map<u64, String>);

impl fmt::Debug for Issues {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_map().entries(self.0.iter()).finish()
    }
}

impl TimeLockAlerter {
    fn collect(
        &mut self,
        root: &str,
        io: &mut impl TimeLockIo,
        now: &mut impl FnMut() -> NaiveDateTime,
    ) {
        let target = self.target;
        let staging = target.staging_name();
        let latest = match io.latest_index(self.chain, staging) {
            Ok(n) => n,
            Err(e) => {
                target.warn(
                    &mut |s| io.warn(s),
                    format_args!("could not fetch latest index: {e}"),
                );
                return;
            }
        };
        for index in self.last_index.saturating_add(1)..=latest {
            let candidate = match io.verify_candidate(self.chain, staging, index, self.last_index) {
                Ok(candidate) => candidate,
                Err(e) => {
                    io.warn(format!(
                        "{} @@ [target: {target:?}] @ [index: {index}]",
                        LimitedDisplay(format_args!("could not verify candidate: {e}"))
                    ));
                    break;
                }
            };
            let lock = VisorTimeLock {
                seen_time: now(),
                binary_hash: candidate.binary_hash,
                socially_verified: false,
                quorum_verified: candidate.quorum_verified,
            };
            let path = target.path(root, index, io);
            let result = serde_json::to_string_pretty(&lock)
                .map_err(|e| e.to_string())
                .and_then(|text| io.save(&path, &text));
            let failed = result.is_err();
            match result {
                Ok(()) => self.last_index = index,
                Err(e) => io.warn(format!(
                    "{} @@ [target: {target:?}] @ [index: {index}]",
                    LimitedDisplay(format_args!("could not save {path}: {e}"))
                )),
            }
            io.discard_candidate();
            if failed {
                break;
            }
        }
    }

    fn find_active(
        &self,
        root: &str,
        base: Option<&str>,
        io: &mut impl TimeLockIo,
        now: &mut impl FnMut() -> NaiveDateTime,
    ) -> Result<u64, String> {
        let (url, path) = self.target.active(self.chain, base);
        let hash = keccak256(&io.active_binary(&url, path)?);
        let time = now();
        for index in self.target.indices(root, io)? {
            if index < self.active_index {
                continue;
            }
            let path = self.target.path(root, index, io);
            match VisorTimeLock::load(&path) {
                Err(e) => io.warn(format!(
                    "{} @@ [index: {index}]",
                    LimitedDisplay(format_args!("could not parse {path}: {e}"))
                )),
                Ok(lock) if lock.binary_hash == hash => {
                    lock.check(time)?;
                    return Ok(index);
                }
                Ok(_) => {}
            }
        }
        Err("active visor does not have corresponding time lock".into())
    }

    fn scan(&self, root: &str, io: &mut impl TimeLockIo) -> Result<(), String> {
        let mut issues = Issues(L1Map::new());
        for index in self.target.indices(root, io)? {
            let path = self.target.path(root, index, io);
            let message = match VisorTimeLock::load(&path) {
                Err(e) => format!("could not load file: {e}"),
                Ok(lock) if !lock.socially_verified && !lock.quorum_verified => format!(
                    "Not socially verified. Confirm the staging release is genuine, then set socially_verified to true in {path}"
                ),
                Ok(_) => continue,
            };
            issues.0.insert(index, message);
        }
        if issues.0.is_empty() {
            Ok(())
        } else {
            Err(format!("visor index to error: {issues:?}"))
        }
    }

    /// One pass of 0x5a35f50. The two directory scans are independent.
    /// A failed candidate ends collection but leaves both checks enabled.
    pub fn poll(
        &mut self,
        cham_dir: &str,
        binaries_url: Option<&str>,
        io: &mut impl TimeLockIo,
        mut now: impl FnMut() -> NaiveDateTime,
    ) {
        self.collect(cham_dir, io, &mut now);
        let target = self.target;
        match self.find_active(cham_dir, binaries_url, io, &mut now) {
            Err(e) => target.warn(
                &mut |s| io.warn(s),
                format_args!("[URGENT ERROR TO CIRCULATE WITH VALIDATORS] {e}"),
            ),
            Ok(index) => {
                let context = format!(
                    " @@ [target: {target:?}] @ [active_index: {}] @ [new_active_index: {index}]",
                    self.active_index
                );
                io.log_verified(
                    &now().format("%Y-%m-%dT%H:%M:%S%.3fZ").to_string(),
                    format!("successfully verified time lock for active visor{context}"),
                );
                let dir = target.directory(cham_dir, &mut |s| io.warn(s));
                match io.save(&format!("{dir}/active"), &index.to_string()) {
                    Ok(()) => self.active_index = index,
                    Err(e) => io.warn(format!(
                        "{}{context}",
                        LimitedDisplay(format_args!("could not save new index: {e}"))
                    )),
                }
            }
        }
        if let Err(e) = self.scan(cham_dir, io) {
            target.warn(
                &mut |s| io.warn(s),
                format_args!("[URGENT RELEASES TO VERIFY] {e}"),
            );
        }
    }

    /// Poll immediately, then wait ten minutes after each completed pass.
    pub fn run(
        mut self,
        cham_dir: &str,
        binaries_url: Option<&str>,
        io: &mut impl TimeLockIo,
        mut now: impl FnMut() -> NaiveDateTime,
        mut sleep: impl FnMut(Duration),
    ) -> ! {
        loop {
            self.poll(cham_dir, binaries_url, io, &mut now);
            sleep(Duration::from_secs(600));
        }
    }
}
