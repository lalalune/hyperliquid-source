use anyhow::{Result, anyhow, bail};
use base::{Chain, Hash, SETTINGS, Signature, Temp, curl::{Body, Request}};
use node_artifacts::{HotfixMetadata, Indexed, NodeMetadata, PublisherBinaryMetadata, VisorMetadata};
use serde::Deserialize;
use std::{hint::black_box, net::Ipv4Addr};

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

/// The payload as the publisher uploaded it and the two signature lists over it.
#[derive(Deserialize)]
pub struct SignedIndexedUpload { pub hvs: serde_json::Value, pub a: Vec<Signature>, pub b: Vec<Signature> }

/// Request with a timeout that is set after the other fields.
fn plain<B: Body>(url: &str, body: Option<B>, timeout: Option<u64>) -> Result<base::curl::Prepared<Temp>> {
    let mut request = Request { url, output: None, body, connect_timeout: None };
    request.connect_timeout = timeout;
    request.prepare::<Temp>()
}

struct Empty;
impl Body for Empty {
    #[track_caller]
    #[inline(never)]
    fn write(&self, path: &str) -> Result<()> {
        black_box((path, std::panic::Location::caller()));
        if black_box(false) { panic!() }
        black_box(Ok(()))
    }
}
/// The four request kinds of the publisher; this function sends the last one.
#[allow(dead_code)]
#[derive(Clone, Copy)]
enum Ask { A, B, C, D }
impl Body for Ask {
    #[track_caller]
    #[inline(never)]
    fn write(&self, path: &str) -> Result<()> {
        black_box((self, path, std::panic::Location::caller()));
        if black_box(false) { panic!() }
        black_box(Ok(()))
    }
}

/// Address below the configured server, or below the default server of the chain.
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
/// Address of the publisher that answers index requests; only two chains have one.
fn publisher_url(chain: Chain) -> Option<String> {
    let ip = match chain {
        Chain::Local | Chain::Sandbox => return None,
        Chain::Testnet => TESTNET,
        Chain::Mainnet => MAINNET,
    };
    let port: u16 = 4005;
    Some(format!("http://{}:{}", ip, port))
}

fn error(message: &'static str) -> anyhow::Error { anyhow::Error::msg(message) }

/// Downloads an upload by its path, or asks the publisher for it, and checks both signature lists and the
/// index before the typed content is returned with it.
#[inline(never)]
fn download<T>(chain: Chain, index: u64, path: Option<String>) -> Result<(SignedIndexedUpload, Indexed<T>)>
where
    Indexed<T>: serde::de::DeserializeOwned,
{
    let prepared = match path {
        Some(path) => {
            let url = artifact_url(chain, &path);
            plain::<Empty>(&url, None, None)?
        }
        None => {
            let Some(url) = publisher_url(chain) else { return Err(error("invalid url")) };
            Request { connect_timeout: Some(5), url: &url, output: None, body: Some(Ask::D) }.prepare::<Temp>()?
        }
    };
    let text = base::output(prepared, "download_signed_indexed_upload")?;
    let upload: SignedIndexedUpload = serde_json::from_str(&text)?;
    let hash = base::blake3_hash(&serde_json::to_vec(&upload.hvs)?);
    if !base::enough_a(chain, &upload.a, hash) { bail!("invalid signatures (a)") }
    if !base::enough_b(chain, &upload.b, hash) { bail!("invalid signatures (b)") }
    let artifact = (|| {
        let artifact: Indexed<T> = serde_json::from_value(upload.hvs.clone())?;
        let index = index;
        if artifact.index != index { return Err(anyhow!("invalid index: {} != {}", artifact.index, index)); }
        Ok(artifact)
    })()?;
    Ok((upload, artifact))
}

fn main() {
    black_box(download::<NodeMetadata> as *const ());
    black_box(download::<VisorMetadata> as *const ());
    black_box(download::<HotfixMetadata> as *const ());
    black_box(download::<PublisherBinaryMetadata> as *const ());
}
