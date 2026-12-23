//! Download, signature check and hash of one binary, read from node #115 0x15a12e0. MIT.
//! Compiled only. Names of types, fields and functions are inferred.
use std::fmt::Display;
use std::hint::black_box;
use std::sync::LazyLock;

use base::curl::{Body, Request};
use base::fu::{RemoveOnDrop, file_keccak};
use base::{Chain, LimitedDisplay, shell};
use chrono::format::{DelayedFormat, StrftimeItems};

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

/// The node starts it with 0x15689d0, see RE-009-node115-abci-program-label.
static PROGRAM: LazyLock<String> = LazyLock::new(|| std::env::args().next().unwrap_or_default());

fn program() -> &'static str {
    PROGRAM.as_str()
}

fn now() -> DelayedFormat<StrftimeItems<'static>> {
    chrono::Utc::now().naive_utc().format("%Y-%m-%dT%H:%M:%S%.3fZ")
}

/// A diagnostic with the values of three variables.
macro_rules! warn {
    ([$($n:ident),*], $($t:tt)*) => {
        println!(
            "{} WARN >>> {} @@ {} @@ [chain: {}] @ [binary_index: {}] @ [prev_downloaded_index: {}]\n",
            now(), program(), LimitedDisplay(format_args!($($t)*)), $(LimitedDisplay(&$n)),*
        )
    };
}

/// Request body with four states, written by code outside this comparison.
pub enum Payload {
    A,
    B,
    C,
    D,
}

pub struct NoBody;

impl Body for NoBody {
    #[inline(never)]
    fn write(&self, path: &str) -> anyhow::Result<()> {
        black_box((self, path));
        black_box(Ok(()))
    }
}

impl Body for Payload {
    #[inline(never)]
    fn write(&self, path: &str) -> anyhow::Result<()> {
        black_box((self, path));
        black_box(Ok(()))
    }
}

pub struct Source {
    pub url: String,
    pub body: Option<Payload>,
}

#[inline]
fn get(url: &str, output: &str) -> anyhow::Result<()> {
    Request::<NoBody> { connect_timeout: Some(5), url, output: Some(output), body: None }.prepare()?.wait()
}

#[inline]
fn post(url: &str, output: &str, body: Payload) -> anyhow::Result<()> {
    let mut request = Request { url, output: Some(output), body: Some(body), connect_timeout: None };
    request.connect_timeout = Some(5);
    request.prepare()?.wait()
}

/// 0x15a3800, compared in RE-001-node115-foundation-curl-wait.
#[inline(never)]
fn download(source: Source, output: &str) -> anyhow::Result<()> {
    let Source { url, body } = source;
    match body {
        None => get(&url, output),
        Some(body) => post(&url, output, body),
    }
    .map_err(|err| anyhow::anyhow!("failed to download: {err}"))
}

/// What the published metadata says about the hash.
#[derive(Clone, Copy)]
pub enum Expected {
    Hash([u8; 32]),
    Unknown,
}

pub struct Signature([u64; 9]);

/// 0x78 bytes: a JSON value and two lists of 72-byte items, dropped in this order by 0x15acc00.
pub struct Signed {
    pub value: serde_json::Value,
    pub first: Vec<Signature>,
    pub second: Vec<Signature>,
}

/// 0x150 bytes, returned by 0x15a20a0.
pub struct Release {
    pub allow_any: Option<u64>,
    pub node: Option<Signed>,
    pub visor: Option<Signed>,
    pub source: Source,
    pub index: u64,
    pub signed: bool,
    pub expected: Expected,
}

pub struct Downloaded {
    pub path: RemoveOnDrop,
    pub signature: Option<RemoveOnDrop>,
    pub hash: [u8; 32],
    pub hash_checked: bool,
}

fn asc(path: &str) -> String {
    format!("{path}.asc")
}

fn check_index(release: &Release, prev: u64) -> anyhow::Result<()> {
    if release.allow_any.is_none() && release.index <= prev {
        anyhow::bail!("download index did not increase: {} <= {}", release.index, prev);
    }
    Ok(())
}

fn matching_hash(path: &str, want: [u8; 32]) -> anyhow::Result<[u8; 32]> {
    let hash = file_keccak(path).map_err(|err| anyhow::anyhow!("invalid binary: {err}"))?;
    if hash != want {
        return Err(anyhow::Error::msg("binary hash mismatch"));
    }
    Ok(hash)
}

fn verify_gpg(signature: &str, file: &str) -> anyhow::Result<()> {
    shell::wait_retry(format!("gpg --verify {signature} {file}"))
        .map_err(|err| anyhow::anyhow!("failed to verify gpg signature: {err}"))
}

fn download_signed(source: Source, path: &str) -> anyhow::Result<RemoveOnDrop> {
    let signature_url = asc(&source.url);
    download(source, path)?;
    let signature = RemoveOnDrop(asc(path));
    get(&signature_url, &signature.0)?;
    verify_gpg(&signature.0, path)?;
    Ok(signature)
}

#[inline(never)]
pub fn fetch(release: Release, chain: Chain, prev: u64) -> anyhow::Result<Downloaded> {
    check_index(&release, prev)?;
    let index = release.index;
    let Release { source, signed, expected, .. } = release;
    warn!([chain, index, prev], "downloading new binary");
    let name = format!("/tmp/binary_download_{}", base::unique_name());
    let path = RemoveOnDrop(format!("{name}.unverified"));
    let signature = if signed {
        Some(download_signed(source, &path.0)?)
    } else {
        download(source, &path.0)?;
        None
    };
    let (hash, hash_checked) = match expected {
        Expected::Hash(want) => (matching_hash(&path.0, want)?, true),
        Expected::Unknown => (file_keccak(&path.0).map_err(|err| anyhow::anyhow!("invalid binary: {err}"))?, false),
    };
    Ok(Downloaded { path, signature, hash, hash_checked })
}

/// Users that keep the shared callees out of line, as the other functions of the node do.
fn main() {
    black_box(fetch as *const ());
    black_box(download as *const ());
    black_box(std::ptr::drop_in_place::<Vec<Signed>> as *const ());
    black_box(std::ptr::drop_in_place::<Signed> as *const ());
    black_box(std::ptr::drop_in_place::<RemoveOnDrop> as *const ());
    black_box(std::ptr::drop_in_place::<Option<RemoveOnDrop>> as *const ());
    black_box(<Request<Payload>>::prepare as *const ());
    black_box(<Request<NoBody>>::prepare as *const ());
    black_box(shell::wait_prepared as *const ());
    black_box(<LimitedDisplay<&u64> as Display>::fmt as *const ());
}
