//! Release records of the node: which file to download, from where, and the hash it must have.
//! Compiled only, never run. Names are inferred.
use anyhow::{Result, anyhow, bail};
use base::{Chain, LimitedDisplay, SETTINGS, Signature};
use chrono::format::{DelayedFormat, StrftimeItems};
use node_artifacts::{HotfixMetadata, Indexed, NodeMetadata, PublisherBinary, PublisherBinaryMetadata, VisorMetadata};
use std::{hint::black_box, net::Ipv4Addr, sync::LazyLock, fmt::Display};

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

static PROGRAM: LazyLock<String> = LazyLock::new(|| std::env::args().next().unwrap_or_default());
fn program() -> &'static str { PROGRAM.as_str() }
fn now() -> DelayedFormat<StrftimeItems<'static>> { chrono::Utc::now().naive_utc().format("%Y-%m-%dT%H:%M:%S%.3fZ") }

macro_rules! error {
    ([$n:ident], $($t:tt)*) => {
        println!("{} ERROR >>> {} @@ {} @@ [index: {}]\n", now(), program(), LimitedDisplay(format_args!($($t)*)), LimitedDisplay($n))
    };
}

/// The signed document and its two signature lists.
pub struct SignedIndexedUpload { pub hvs: serde_json::Value, pub a: Vec<Signature>, pub b: Vec<Signature> }

#[allow(dead_code)]
#[derive(Clone, Copy)]
pub enum Ask { A, B, C, D }

/// Address of a binary, with the request body kind and number for a hotfix.
pub struct Location { pub hotfix: Option<u64>, pub url: String, pub body: Option<Ask> }

pub struct Release {
    pub location: Location,
    pub node: Option<SignedIndexedUpload>,
    pub visor: Option<SignedIndexedUpload>,
    pub index: u64,
    pub signed: bool,
    pub hash: Result<[u8; 32], ()>,
}

/// Which binary is wanted.
pub enum Binary {
    Node { index: u64 },
    Hotfix { index: u64, current: u64 },
    Visor { index: u64 },
    Publisher { binary: PublisherBinary, index: u64 },
}

pub struct State { pub a: [u64; 2], pub hardfork_version: u64 }

/// Stand-in for the signed download, one instance for each content (RE-012-i3912-signed-indexed-download).
#[inline(never)]
fn download<T>(chain: Chain, index: u64, path: Option<String>) -> Result<(SignedIndexedUpload, Indexed<T>)>
where Indexed<T>: serde::de::DeserializeOwned {
    black_box(std::any::type_name::<T>()); // keeps the four instances apart
    black_box((|_, _, _| Err(anyhow::Error::msg("x"))) as fn(Chain, u64, Option<String>) -> Result<(SignedIndexedUpload, Indexed<T>)>)(chain, index, path)
}

fn artifact_url(chain: Chain, path: &str) -> String {
    let base = SETTINGS.binaries_url.as_deref().unwrap_or(match chain {
        Chain::Local | Chain::Sandbox => "dummy-url",
        Chain::Testnet => "https://binaries.hyperliquid-testnet.xyz",
        Chain::Mainnet => "https://binaries.hyperliquid.xyz",
    });
    format!("{}/{}", base, path)
}

const TESTNET: Ipv4Addr = Ipv4Addr::new(35, 75, 72, 69);
const MAINNET: Ipv4Addr = Ipv4Addr::new(35, 79, 176, 46);
fn ip_url(ip: Ipv4Addr, port: u16) -> String { format!("http://{}:{}", ip, port) }
fn publisher_url(chain: Chain) -> Option<String> {
    let ip = match chain {
        Chain::Local | Chain::Sandbox => return None,
        Chain::Testnet => TESTNET,
        Chain::Mainnet => MAINNET,
    };
    Some(ip_url(ip, 4005))
}

fn error(message: &'static str) -> anyhow::Error { anyhow::Error::msg(message) }

fn invalid_metadata(err: anyhow::Error) -> anyhow::Error { anyhow!("invalid metadata: {err}") }

const NODE_METADATA: &str = "node_metadata.json";
const VISOR_METADATA: &str = "visor_metadata.json";

fn check_state(state: Option<&State>, version: u64) -> Result<()> {
    if let Some(state) = state {
        if state.hardfork_version > version {
            return Err(anyhow::Error::msg(format!("state hardfork version {} is newer than binary hardfork version {}", state.hardfork_version, version)));
        }
    }
    Ok(())
}

trait Versioned { fn hardfork_version(&self) -> u64; }
impl Versioned for NodeMetadata { fn hardfork_version(&self) -> u64 { self.hv } }
impl Versioned for HotfixMetadata { fn hardfork_version(&self) -> u64 { self.hv } }

fn checked<T: Versioned>(chain: Chain, index: u64, path: Option<String>, state: Option<&State>) -> Result<(SignedIndexedUpload, Indexed<T>)>
where Indexed<T>: serde::de::DeserializeOwned {
    let (upload, artifact) = download::<T>(chain, index, path).map_err(invalid_metadata)?;
    check_state(state, artifact.content.hardfork_version())?;
    Ok((upload, artifact))
}

fn visor_hash(metadata: Result<(SignedIndexedUpload, Indexed<VisorMetadata>)>, index: &u64) -> Result<[u8; 32]> {
    let hash = metadata.map(|(_, artifact)| artifact.content.h.0);
    if let Err(err) = &hash { error!([index], "invalid visor metadata: {}", err) }
    hash
}
fn publisher_visor_hash(metadata: Result<(SignedIndexedUpload, Indexed<PublisherBinaryMetadata>)>, binary: PublisherBinary, index: &u64) -> Result<[u8; 32]> {
    let hash = metadata.and_then(|(_, artifact)| {
        let found = base::Shown(artifact.content.n as u8);
        if found.0 != binary as u8 { bail!("unexpected publisher binary: {found}") }
        Ok(artifact.content.h.0)
    });
    if let Err(err) = &hash { error!([index], "invalid publisher visor metadata: {}", err) }
    hash
}
fn publisher_hash(artifact: Indexed<PublisherBinaryMetadata>, binary: PublisherBinary) -> Result<[u8; 32]> {
    let found = base::Shown(artifact.content.n as u8);
    if found.0 != binary as u8 { return Err(anyhow!("unexpected publisher binary: {found}")) }
    Ok(artifact.content.h.0)
}

impl Location { fn at(url: String) -> Self { Location { hotfix: None, url, body: None } } }
fn path_url(chain: Chain, path: String) -> String { artifact_url(chain, &path) }
fn plain(location: Location, index: u64, signed: bool, hash: Result<[u8; 32], ()>) -> Release {
    Release { location, node: None, visor: None, index, signed, hash }
}
fn node(chain: Chain, root: &str, index: u64, state: Option<&State>) -> Result<Release> {
    let path = format!("{}/{}/{}", root, index, NODE_METADATA);
    let (upload, artifact) = checked::<NodeMetadata>(chain, index, Some(path), state)?;
    let url = artifact_url(chain, &format!("{}/{}/hl-node", root, index));
    let mut release = plain(Location::at(url), index, true, Ok(artifact.content.bh.0));
    release.node = Some(upload);
    Ok(release)
}
fn hotfix(chain: Chain, index: u64, current: u64, state: Option<&State>) -> Result<Release> {
    let (upload, artifact) = checked::<HotfixMetadata>(chain, index, None, state)?;
    let number = artifact.content.ha.is;
    if number <= current { bail!("index did not increase: {number} <= {current}") }
    let url = publisher_url(chain).ok_or_else(|| error("skipping binary download"))?;
    let mut release = plain(Location::at(url), index, false, Ok(artifact.content.hash.0));
    release.location.hotfix = Some(number);
    release.location.body = Some(Ask::C);
    release.visor = Some(upload);
    Ok(release)
}
fn visor(chain: Chain, root: &str, index: u64) -> Release {
    let path = format!("{}/{}/{}", root, index, VISOR_METADATA);
    let metadata = download::<VisorMetadata>(chain, index, Some(path));
    let hash = match visor_hash(metadata, &index) { Ok(hash) => Ok(hash), Err(_) => Err(()) };
    let url = artifact_url(chain, &format!("{}/{}/hl-visor", root, index));
    let mut release = plain(Location::at(url), index, true, hash);
    release.node = None;
    release
}
fn published(chain: Chain, binary: PublisherBinary, index: &u64) -> Result<Result<[u8; 32], ()>> {
    let metadata = download::<PublisherBinaryMetadata>(chain, *index, Some(base::publisher_metadata_path(binary as u8, *index)));
    if let PublisherBinary::Visor = binary {
        return Ok(if let Ok(hash) = publisher_visor_hash(metadata, binary, index) { Ok(hash) } else { Err(()) });
    }
    let (_, artifact) = metadata.map_err(invalid_metadata)?;
    Ok(Ok(publisher_hash(artifact, binary)?))
}
fn publisher(chain: Chain, binary: PublisherBinary, index: u64) -> Result<Release> {
    let hash = published(chain, binary, &index)?;
    let url = match base::publisher_name(binary as u8, index) { path => path_url(chain, path) };
    let mut release = plain(Location::at(url), index, false, hash);
    release.node = None;
    Ok(release)
}
#[inline(never)]
pub fn release(binary: &Binary, chain: Chain, root: &str, state: Option<&State>) -> Result<Release> {
    match *binary {
        Binary::Node { index } => node(chain, root, index, state),
        Binary::Hotfix { index, current } => hotfix(chain, index, current, state),
        Binary::Visor { index } => Ok(visor(chain, root, index)),
        Binary::Publisher { binary, index } => publisher(chain, binary, index),
    }
}

fn main() {
    black_box(release as *const ());
    black_box(download::<NodeMetadata> as *const ());
    black_box(download::<VisorMetadata> as *const ());
    black_box(download::<HotfixMetadata> as *const ());
    black_box(download::<PublisherBinaryMetadata> as *const ());
    black_box(std::ptr::drop_in_place::<Vec<SignedIndexedUpload>> as *const ());
    black_box(std::ptr::drop_in_place::<SignedIndexedUpload> as *const ());
    black_box(<LimitedDisplay<&u64> as Display>::fmt as *const ());
    black_box(program as *const ());
}
