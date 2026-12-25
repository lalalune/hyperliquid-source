use crate::json::{self, Value};
use anyhow::Result;
use base::{curl::{Body, Prepared, Request}, Chain, Temp, SETTINGS};
use std::{hint::black_box, net::Ipv4Addr};

/// A compact signature: two 256-bit words and the recovery value.
pub struct Signature { pub r: [u64; 4], pub s: [u64; 4], pub v: u64 }
/// The payload as the publisher uploaded it and the two signature lists over it.
pub struct SignedIndexedUpload { pub hvs: Value, pub a: Vec<Signature>, pub b: Vec<Signature> }
/// What the check returns for a good upload; only its size and its two-valued first word are known here.
pub struct Checked { pub first: Option<u64>, pub rest: [u64; 6] }

/// Request with a timeout that is set after the other fields.
fn plain<B: Body>(url: &str, body: Option<B>, timeout: Option<u64>) -> Result<Prepared<Temp>> {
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

/// Boundary of the signature and index check 0x50da0e0.
#[inline(never)]
pub fn check(upload: &SignedIndexedUpload, chain: Chain, index: Option<u64>) -> Result<Checked> {
    black_box((upload, chain, index));
    if black_box(false) { panic!() }
    black_box(None).unwrap()
}

/// Downloads an upload by its path, or asks the publisher for it, and returns it with its checked content.
#[inline(never)]
pub fn download(chain: Chain, index: u64, path: Option<String>) -> Result<(SignedIndexedUpload, Checked)> {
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
    let upload: SignedIndexedUpload = json::from_str(&text)?;
    let checked = check(&upload, chain, Some(index))?;
    Ok((upload, checked))
}
