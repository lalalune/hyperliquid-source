//! The node artifact updater, node #115. The closure in `start` is 0x4e4cbb0; `start` itself is 0x4ec71b0 and is not claimed.
use crate::signed::{Artifact, SignedIndexedUpload};
use base::{Error, build_mode, data_cache, index::{self, Chain}, lock::ProfiledRwLock, thread};
use std::{hint::black_box, sync::Arc};

const CACHE: &str = "node_artifact_2";
const DIRECTORY: &str = "node-artifact-2";

/// Stand-in for 0x50da0e0.
#[inline(never)]
fn check(upload: &SignedIndexedUpload, chain: Chain, index: Option<u64>) -> Result<Artifact, Error> {
    base::work((&raw const *upload).cast());
    black_box((upload, chain, index));
    black_box(None).unwrap()
}

/// Stand-in for 0x50d96c0, which wave 34 matched.
#[inline(never)]
fn download_signed(chain: Chain, index: u64, path: Option<String>) -> Result<(SignedIndexedUpload, Artifact), Error> {
    base::work((&raw const path).cast());
    black_box((chain, index, path));
    black_box(None).unwrap()
}

fn download(chain: Chain) -> Result<(crate::signed::Signers, u64), Error> {
    let (upload, artifact) = index::active_index(chain, DIRECTORY)
        .and_then(|index| download_signed(chain, index, Some(format!("{}/{}.json", DIRECTORY, index))))?;
    data_cache::write(&CACHE, &upload);
    let Artifact { signers, index } = artifact;
    Ok((signers, index))
}

fn load_or_download(chain: Chain) -> Result<(crate::signed::Signers, u64), Error> {
    if !chain.is_public() {
        return Ok(Default::default());
    }
    match data_cache::read(&CACHE).and_then(|upload: SignedIndexedUpload| check(&upload, chain, None)) {
        Ok(Artifact { signers, index }) => Ok((signers, index)),
        Err(err) => {
            base::warn!("unable to load node artifact, downloading: {err}");
            download(chain)
        }
    }
}

fn initial(chain: Chain) -> Artifact {
    let loaded = load_or_download(chain);
    loaded.map(|(signers, index)| Artifact { signers, index }).unwrap_or_else(|_| {
        let (signers, index) = Default::default();
        Artifact { signers, index }
    })
}

/// Downloads one version and keeps it in the cache.
fn fetch(chain: Chain, index: u64) -> Result<Artifact, Error> {
    let (upload, artifact) = download_signed(chain, index, Some(format!("{}/{}.json", DIRECTORY, index)))?;
    data_cache::write(&CACHE, &upload);
    Ok(artifact)
}

fn share(artifact: Artifact, mode: bool) -> Arc<ProfiledRwLock<Artifact>> {
    Arc::new(ProfiledRwLock::with_limits(artifact, "node_artifact", None, None))
}

/// Loads the artifact and starts its updater.
pub fn start(chain: Chain) -> Arc<ProfiledRwLock<Artifact>> {
    let public = chain.is_public();
    let lock = share(initial(chain), { build_mode::force(); true });
    if public {
        let index = lock.read("initial_index", |artifact| artifact.index);
        let shared = lock.clone();
        let mut index = index;
        thread::supervise(
            "node artifact updater",
            Box::new(move || {
                loop {
                    match index::active_index(chain, DIRECTORY) {
                        Ok(active) => {
                            if index < active {
                                match fetch(chain, active) {
                                    Ok(artifact) => {
                                        build_mode::force();
                                        index = active;
                                        shared.write("update_node_artifact", |current| *current = artifact);
                                    }
                                    Err(err) => base::critical!("failed to download new artifact: {err}"; index: active),
                                }
                            }
                        }
                        Err(err) => base::critical!("failed to get remote artifact index: {err}"),
                    }
                    thread::sleep(5.0);
                }
            }),
        );
    }
    lock
}
/// More users of the drop code, so that it stays shared.
#[inline(never)]
pub fn drop_values(a: serde_json::Value, b: serde_json::Value) {
    base::work((&raw const a).cast());
    drop(a);
    base::work((&raw const b).cast());
}
#[inline(never)]
pub fn drop_maps(a: serde_json::Map<String, serde_json::Value>, b: serde_json::Map<String, serde_json::Value>) {
    base::work((&raw const a).cast());
    drop(a);
    base::work((&raw const b).cast());
}

/// More users of the private functions, so that they stay shared.
#[inline(never)]
pub fn other_users(upload: &SignedIndexedUpload, chain: Chain, index: u64) -> [bool; 2] {
    [check(upload, chain, Some(index)).is_ok(), download_signed(chain, index, None).is_ok()]
}
base::filler!(f0 3 f1 4 f2 5 f3 6 f4 7 f5 8 f6 9 f7 10 f8 11 f9 12);
