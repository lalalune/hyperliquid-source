use std::collections::BTreeSet;
use std::net::Ipv4Addr;
#[cfg(unix)]
use std::{borrow::Cow, ffi::OsStr, fs, os::unix::ffi::OsStrExt, path::Path};

use serde::{Deserialize, Serialize};

use super::GossipConfigInner;
use crate::{cli::Chain, error::NodeError};

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq, PartialOrd, Ord)]
pub enum RootNodeIp {
    Ip(Ipv4Addr),
}

/// The six serialized fields read at `0x5261d90` (JSON) and `0x48d0280` (MessagePack).
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename = "GossipConfigInner")]
pub struct GossipConfigFile {
    pub root_node_ips: Vec<RootNodeIp>,
    pub try_new_peers: bool,
    pub chain: Chain,
    #[serde(default)]
    pub reserved_peer_ips: BTreeSet<Ipv4Addr>,
    #[serde(default)]
    pub n_gossip_peers: Option<usize>,
    #[serde(default)]
    pub split_client_blocks: bool,
}

impl GossipConfigFile {
    pub fn from_json(input: &str) -> Result<Self, NodeError> {
        serde_json::from_str(input).map_err(|err| NodeError::Config(err.to_string()))
    }

    pub fn from_msgpack(input: &[u8]) -> Result<Self, NodeError> {
        let mut decoder = rmp_serde::Deserializer::from_read_ref(input);
        decoder.set_max_depth(32);
        Self::deserialize(&mut decoder).map_err(|err| NodeError::Config(err.to_string()))
    }

    #[cfg(unix)]
    pub fn read(path: &Path) -> Result<Self, NodeError> {
        Self::read_resolved(&resolve_path(path))
    }

    #[cfg(unix)]
    pub(super) fn read_resolved(path: &Path) -> Result<Self, NodeError> {
        if !path.is_file() {
            return Err(NodeError::MissingConfigFln(path.display().to_string()));
        }
        // File dispatch supplies the operation and expanded path before the
        // underlying codec or I/O error. Bare slice decoders have no path.
        let invalid = |operation: &str, message: String| NodeError::InvalidConfigFln {
            fln: path.display().to_string(),
            err: format!("{operation}: {}: {message}", path.display()),
        };
        let decode_error = |operation, err| match err {
            NodeError::Config(message) => invalid(operation, message),
            other => other,
        };
        if path
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("rmp"))
        {
            let bytes = fs::read(path).map_err(|err| invalid("read", err.to_string()))?;
            Self::from_msgpack(&bytes).map_err(|err| decode_error("rmp_from_slice", err))
        } else {
            let text = fs::read_to_string(path)
                .map_err(|err| invalid("read_to_string", err.to_string()))?;
            Self::from_json(&text).map_err(|err| decode_error("serde_json::from_str", err))
        }
    }

    /// Apply explicit settings to the runtime's existing defaults.
    pub fn into_runtime(self) -> Result<GossipConfigInner, NodeError> {
        let runtime = self.into_snapshot();
        runtime.validate()?;
        Ok(runtime)
    }

    /// The successful file tracker branch at 0x57d311e moves the decoded
    /// fields directly, without repeating startup's root and chain checks.
    pub(super) fn into_snapshot(self) -> GossipConfigInner {
        let roots = self
            .root_node_ips
            .into_iter()
            .map(|RootNodeIp::Ip(ip)| ip)
            .collect();
        let mut runtime = GossipConfigInner::for_roots(self.chain, roots);
        runtime.try_new_peers = self.try_new_peers;
        runtime.reserved_peer_ips = self.reserved_peer_ips.into_iter().collect();
        if let Some(limit) = self.n_gossip_peers {
            runtime.n_gossip_peers = limit;
        }
        runtime.split_client_blocks = self.split_client_blocks;
        runtime
    }
}

#[cfg(unix)]
pub(super) fn resolve_path(path: &Path) -> Cow<'_, Path> {
    // 0x1500c10 joins the raw suffix, including any additional leading slash.
    let Some(suffix) = path.as_os_str().as_bytes().strip_prefix(b"~/") else {
        return Cow::Borrowed(path);
    };
    let mut expanded =
        std::ffi::OsString::from(&global_constants::static_config::STATIC_CONFIG.home_dir);
    expanded.push("/");
    expanded.push(OsStr::from_bytes(suffix));
    Cow::Owned(expanded.into())
}

#[cfg(all(unix, test))]
mod tests {
    use super::*;

    #[test]
    fn tilde_expansion_retains_the_full_raw_suffix() {
        // Initializing the native static config can create a data directory. Isolate its home.
        const CHILD: &str = "HL115_GOSSIP_PATH_FIXTURE";
        if std::env::var_os(CHILD).is_none() {
            let nonce = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let dir = std::env::temp_dir()
                .join(format!("hl-gossip-tilde-{}-{nonce}", std::process::id()));
            fs::create_dir(&dir).unwrap();
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "gossip_config::file::tests::tilde_expansion_retains_the_full_raw_suffix",
                ])
                .env(CHILD, &dir)
                .env("HOME", &dir)
                .output()
                .unwrap();
            let initialized = dir.join("hl").is_dir();
            fs::remove_dir_all(dir).unwrap();
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
            assert!(initialized);
            return;
        }
        let source = Path::new(OsStr::from_bytes(b"~//dir/\xff.json"));
        let home = std::env::var_os(CHILD).unwrap();
        let mut expected = home.as_bytes().to_vec();
        expected.extend_from_slice(b"//dir/\xff.json");
        assert_eq!(resolve_path(source).as_os_str().as_bytes(), expected);
        assert!(Path::new(&home).join("hl").is_dir());
        for literal in ["~", "~user/file", "./~/file"] {
            assert!(matches!(resolve_path(Path::new(literal)), Cow::Borrowed(_)));
        }
    }
}
