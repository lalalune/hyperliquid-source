//! INFERRED #115 RE-012-peer-ingress. Network adapter for 0x4ec71b0.
//! The native reader owns retries, index binding, signed payload parsing
//! and both chain-specific quorum checks. Only the verified result is used.
//! A missing signer map must never install the zero-policy fallback here.
use super::{Chain, NodeError, gossip_error};
use node_runtime::{GossipArtifactIo, GossipArtifactRequest as Request, GossipArtifacts};
use std::{
    fs::File,
    io::{self, Read},
    process::{Command, Stdio},
    time::Duration,
};

const LIMIT: u64 = 4 << 20;

pub(super) fn bounded(reader: impl Read, limit: u64) -> Result<Vec<u8>, NodeError> {
    let mut bytes = Vec::new();
    reader
        .take(limit + 1)
        .read_to_end(&mut bytes)
        .map_err(gossip_error)?;
    if bytes.len() as u64 > limit {
        return Err(gossip_error("oversize node artifact"));
    }
    Ok(bytes)
}

pub(super) fn download(chain: Chain, path: &str, limit: u64) -> Result<Vec<u8>, NodeError> {
    // 0x158813c / 0x15881a9. The artifact name is relative to the
    // chain's base URL. No shell, peer-selected URL or redirect.
    let base = match chain {
        Chain::Testnet => "https://binaries.hyperliquid-testnet.xyz",
        Chain::Mainnet => "https://binaries.hyperliquid.xyz",
        _ => return Err(NodeError::Chain),
    };
    let mut child = Command::new("curl")
        .args([
            "-q",
            "-fsS",
            "--proto",
            "=https",
            "--connect-timeout",
            "5",
            "--max-time",
            "10",
            "--max-filesize",
            &limit.to_string(),
        ])
        .arg(format!("{base}/{path}"))
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .spawn()
        .map_err(gossip_error)?;
    let body = bounded(child.stdout.take().expect("piped stdout"), limit);
    let status = child.wait().map_err(gossip_error)?;
    if !status.success() {
        return Err(gossip_error(format!("artifact download {status}")));
    }
    body
}

struct Source {
    cached: Option<Vec<u8>>,
    remote: bool,
    rejected_cache: Option<String>,
    downloaded: bool,
}

impl GossipArtifactIo for Source {
    fn read(&mut self, chain: Chain, req: Request) -> Result<Vec<u8>, NodeError> {
        if req == Request::Cache {
            return self
                .cached
                .take()
                .ok_or_else(|| gossip_error("no cached artifact"));
        }
        if !self.remote {
            return Err(gossip_error("artifact download disabled"));
        }
        download(chain, &req.path(), LIMIT)
    }

    // The CLI holds the verified policy for one bounded pass. No shared
    // cache writes and no overwrite of an operator's existing policy.
    fn save(&mut self, _: Chain, _: &str) -> Result<(), NodeError> {
        self.downloaded = true;
        Ok(())
    }
    fn wait(&mut self, duration: Duration) {
        if self.remote {
            std::thread::sleep(duration);
        }
    }
    fn warn(&mut self, req: Request, err: &NodeError) {
        if req == Request::Cache && !self.remote {
            self.rejected_cache = Some(err.to_string());
        }
    }
}

pub(super) fn load(chain: Chain, allow_remote: bool) -> Result<Option<GossipArtifacts>, NodeError> {
    let cached = match File::open(Request::Cache.path()) {
        Ok(file) => Some(bounded(file, LIMIT)?),
        Err(e) if e.kind() == io::ErrorKind::NotFound && allow_remote => None,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(gossip_error(e)),
    };
    let mut source = Source {
        remote: cached.is_none(),
        cached,
        rejected_cache: None,
        downloaded: false,
    };
    let curve = &node115_consensus::verification_primitives().curve;
    let policy = GossipArtifacts::bootstrap(chain, &mut source, curve);
    if let Some(reason) = source.rejected_cache {
        return Err(gossip_error(reason));
    }
    if source.remote && !source.downloaded {
        eprintln!("no verified remote signer policy, accepting only chain signature lists");
        return Ok(None);
    }
    Ok(Some(policy))
}
