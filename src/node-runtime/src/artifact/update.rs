//! #115 startup (0x4ec71b0) and a single poll of the writer (0x4e4cbb0).
use std::time::Duration;

use net_utils::WireSignature;
use node115_nested_certificate_decision::recover::{Secp256k1, recover_address};

use super::signed::Upload;
use super::{ARTIFACT_POLL_INTERVAL_SECS, GossipArtifact, GossipArtifacts, NODE_ARTIFACT_DIR};
use crate::{Chain, NodeError};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GossipArtifactRequest {
    Cache,
    Active,
    Indexed(u64),
}

impl GossipArtifactRequest {
    /// Cache names are relative to the configured local directory.
    /// Active and indexed names are relative to the artifact source.
    pub fn path(self) -> String {
        match self {
            Self::Cache => super::NODE_ARTIFACT_CACHE.filename(),
            Self::Active => format!("{NODE_ARTIFACT_DIR}/active"),
            Self::Indexed(index) => format!("{NODE_ARTIFACT_DIR}/{index}.json"),
        }
    }
}

/// The caller provides file and transport operations. A remote read is
/// one attempt. A failed process status counts as a read error.
pub trait GossipArtifactIo {
    fn read(&mut self, chain: Chain, request: GossipArtifactRequest) -> Result<Vec<u8>, NodeError>;
    /// Store the verified, pretty-printed signed JSON at the cache path.
    fn save(&mut self, chain: Chain, signed_json: &str) -> Result<(), NodeError>;
    fn wait(&mut self, duration: Duration);
    fn warn(&mut self, request: GossipArtifactRequest, error: &NodeError);
}

fn remote(
    io: &mut impl GossipArtifactIo,
    chain: Chain,
    request: GossipArtifactRequest,
) -> Result<String, NodeError> {
    // 0x1535e5f passes the three doubles at 0x466aa8 to 0x1561bb0.
    // UTF-8 conversion happens inside an attempt. Parsing happens after it.
    let mut delays = [1, 3, 10].into_iter();
    loop {
        let attempt = io.read(chain, request).and_then(|bytes| {
            String::from_utf8(bytes).map_err(|e| NodeError::Config(e.to_string()))
        });
        match attempt {
            Ok(text) => return Ok(text),
            Err(error) => match delays.next() {
                Some(seconds) => io.wait(Duration::from_secs(seconds)),
                None => return Err(error),
            },
        }
    }
}

fn active(io: &mut impl GossipArtifactIo, chain: Chain) -> Result<u64, NodeError> {
    remote(io, chain, GossipArtifactRequest::Active)?
        .trim()
        .parse::<u64>()
        .map_err(|e| NodeError::Config(e.to_string()))
}

fn download(
    io: &mut impl GossipArtifactIo,
    chain: Chain,
    index: u64,
    recover: impl FnMut(&WireSignature, &[u8; 32]) -> Option<[u8; 20]>,
) -> Result<GossipArtifact, NodeError> {
    let text = remote(io, chain, GossipArtifactRequest::Indexed(index))?;
    let upload = Upload::parse(text.trim())?;
    let verified = upload.verify(chain, Some(index), recover)?;
    // Both cache writes unwrap before the verified policy can be published.
    io.save(chain, &upload.cache_json()?).unwrap();
    Ok(verified)
}

impl GossipArtifacts {
    /// Load the initial policy. The caller drives the single updater by
    /// calling poll_once on the resulting state.
    ///
    /// # Panics
    /// A failed cache write reaches the unwrap at 0x5942c7e.
    pub fn bootstrap(chain: Chain, io: &mut impl GossipArtifactIo, curve: &impl Secp256k1) -> Self {
        Self::bootstrap_with(chain, io, |sig, hash| {
            recover_address(curve, &sig.to_bytes(), hash).ok()
        })
    }

    /// The supplied recovery function must authenticate the signature
    /// against the provided digest. Cache reads have no announced index.
    pub fn bootstrap_with(
        chain: Chain,
        io: &mut impl GossipArtifactIo,
        mut recover: impl FnMut(&WireSignature, &[u8; 32]) -> Option<[u8; 20]>,
    ) -> Self {
        let initial = match chain {
            Chain::Local | Chain::Sandbox => GossipArtifact::default(),
            Chain::Testnet | Chain::Mainnet => {
                let cache = io
                    .read(chain, GossipArtifactRequest::Cache)
                    .and_then(|bytes| {
                        let text = std::str::from_utf8(&bytes)
                            .map_err(|e| NodeError::Config(e.to_string()))?;
                        Upload::parse(text)?.verify(chain, None, &mut recover)
                    });
                cache.unwrap_or_else(|error| {
                    io.warn(GossipArtifactRequest::Cache, &error);
                    // 0x4ec7528..0x4ec7560 installs the empty policy if
                    // the remote index or its signed value is unavailable.
                    active(io, chain)
                        .and_then(|index| download(io, chain, index, recover))
                        .unwrap_or_default()
                })
            }
        };
        Self::new(chain, initial)
    }

    /// Drive one poll including the final five-second wait. Returns true
    /// when a newer verified policy was published.
    ///
    /// # Panics
    /// A failed cache write reaches the unwrap at 0x4e4d405.
    pub fn poll_once(&self, io: &mut impl GossipArtifactIo, curve: &impl Secp256k1) -> bool {
        self.poll_once_with(io, |sig, hash| {
            recover_address(curve, &sig.to_bytes(), hash).ok()
        })
    }

    /// Use a caller-provided signature verifier for this poll.
    pub fn poll_once_with(
        &self,
        io: &mut impl GossipArtifactIo,
        recover: impl FnMut(&WireSignature, &[u8; 32]) -> Option<[u8; 20]>,
    ) -> bool {
        if matches!(self.chain, Chain::Local | Chain::Sandbox) {
            return false;
        }
        let mut request = GossipArtifactRequest::Active;
        let result = active(io, self.chain).and_then(|index| {
            request = GossipArtifactRequest::Indexed(index);
            self.refresh(index, |chain, index| download(io, chain, index, recover))
        });
        let updated = result.unwrap_or_else(|error| {
            io.warn(request, &error);
            false
        });
        io.wait(Duration::from_secs_f64(ARTIFACT_POLL_INTERVAL_SECS));
        updated
    }
}
