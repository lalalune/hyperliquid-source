//! INFERRED #115 RE-012-peer-ingress. Synchronous owner of the recovered
//! NV receiver and the checkpoint follower. No network policy in this module.
//! Checkpoint data supplies all trust inputs, never an incoming status reply.

mod named;
pub use named::{NamedVerifier, Verified};

use super::{NodeEngine, QcFollower, Refusal, client_parent_hash, nv_state};
use crate::engine::BINARY_HARDFORK_VERSION;
use global_constants::ChainName;
use node_runtime::{
    LocalAbciCheckpoint, LocalStatusPlan, NodeError,
    artifact::{IndexedNodeMetadata, NODE_METADATA_FILENAME},
    gossip_config::GossipConfigInner,
    gossip_rpc::wire::{Client, replay_parent_projection},
    peer_sync::{
        BootstrapReply, ExecutionWait, NvExecution, NvProposers, NvReplay, NvStreamError,
        NvStreamIo, ReplayOutcome,
    },
};
use node115_base::time::{NaiveDateTime, utc_now};
use node115_client_block_success::AdmittedTimestamp;
use std::{
    fs::File,
    io::{self, Read},
    ops::ControlFlow,
    path::Path,
    sync::{Arc, RwLock},
    time::Duration,
};

pub struct CheckpointSync {
    follower: QcFollower,
    // Held until all writable engine handles have been dropped.
    _lock: File,
}

/// INFERRED #115 RE-012-peer-ingress. A failed peer can be replaced
/// before execution. A local failure may leave a published checkpoint
/// ahead of the in-memory engine, so never retry it in this process.
#[derive(Debug)]
pub enum SyncFailure {
    Disconnect(String),
    Stop(io::Error),
}

impl From<SyncFailure> for io::Error {
    fn from(failure: SyncFailure) -> Self {
        match failure {
            SyncFailure::Disconnect(reason) => io::Error::other(reason),
            SyncFailure::Stop(error) => error,
        }
    }
}

/// Published only after the detached replay was persisted and adopted.
/// The root is local. No peer assertion of that root has been verified.
pub struct Applied {
    pub height: u64,
    pub round: u64,
    pub root: String,
    pub frozen: bool,
}

// Local trust input only. Never replace a missing public-chain trust input
// with a version advertised by the sender. Loopback fixtures use fork 1.
fn startup_version(config: &GossipConfigInner, dir: &Path) -> io::Result<(u64, bool)> {
    match signed_version(config.chain, dir)? {
        Some(hv) => Ok((hv, true)),
        None if config.root_ips().all(|ip| ip.is_loopback()) => {
            Ok((BINARY_HARDFORK_VERSION, false))
        }
        None => Err(io::Error::new(
            io::ErrorKind::NotFound,
            "public sync requires node_metadata.json in the data directory",
        )),
    }
}

pub(crate) fn signed_version(chain: node_runtime::Chain, dir: &Path) -> io::Result<Option<u64>> {
    // Engine execution is always bound to the reconstruction target.
    signed_version_at(chain, dir, 115)
}

fn signed_version_at(
    chain: node_runtime::Chain,
    dir: &Path,
    index: u64,
) -> io::Result<Option<u64>> {
    let file = match File::open(dir.join(NODE_METADATA_FILENAME)) {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    let mut bytes = Vec::new();
    file.take(64 * 1024 + 1).read_to_end(&mut bytes)?;
    let doc = IndexedNodeMetadata::from_signed_json(
        &bytes,
        chain,
        index,
        &node115_consensus::verification_primitives().curve,
    )
    .map_err(|error| match error {
        // The text of 0x50d9c50, which the startup check prints as it is.
        NodeError::Config(text) => io::Error::other(text),
        error => io::Error::other(error),
    })?;
    Ok(Some(doc.metadata.hv))
}

// INFERRED #115 RE-012-peer-ingress. Use the engine's root-covered
// hardfork and actual selected checkpoint. The JSON file cannot assign
// a version. It is a redundant position check in the sync path only.
fn inspect_sync(chain: ChainName, dir: &Path, version: u64) -> io::Result<NodeEngine> {
    let engine = NodeEngine::inspect(chain, dir).map_err(io::Error::other)?;
    let height = engine
        .restored_from_checkpoint()
        .ok_or_else(|| io::Error::other("sync requires a trusted existing checkpoint"))?;
    node115_abci::state::validate_hardfork_version(engine.hardfork_version(), version)
        .map_err(|e| io::Error::other(format!("hardfork mismatch: {e:?}")))?;
    let db = node115_db::db_home::DbHome::new(dir).map_err(io::Error::other)?;
    let live = db.checkpoint_dir_for_height(height);
    let path =
        if live.join("CHECKPOINT_COMPLETE").is_file() && live.join("checkpoint.bin").is_file() {
            live
        } else {
            crate::checkpoint_dir::interrupted_replacement(&db.checkpoint_subdir())
                .filter(|(saved, _)| *saved == height)
                .ok_or_else(|| io::Error::other("sync checkpoint disappeared"))?
                .1
        };
    #[derive(serde::Deserialize)]
    struct Position {
        height: u64,
        round: u64,
        hardfork_version: u64,
    }
    let meta: Position = serde_json::from_reader(File::open(path.join("abci_state_meta.json"))?)
        .map_err(io::Error::other)?;
    if (meta.height, meta.round, meta.hardfork_version) != (height, engine.latest_round(), version)
    {
        return Err(io::Error::other("sync checkpoint position mismatch"));
    }
    Ok(engine)
}

fn validate(engine: &NodeEngine) -> io::Result<()> {
    if engine.restored_from_checkpoint().is_none() {
        return Err(io::Error::other(
            "sync requires a trusted existing checkpoint",
        ));
    }
    if engine.is_frozen() {
        return Err(io::Error::other("checkpoint is frozen"));
    }
    let [_, anchor] = engine.hardfork_pair();
    let boundary =
        engine.latest_height() == engine.initial_height() && engine.latest_round() == anchor;
    if engine.latest_round() < anchor
        || engine.latest_height() < engine.initial_height()
        || (engine.last_verified_block_digest().is_none() && !boundary)
    {
        return Err(io::Error::other(
            "checkpoint has no verified tip for its round",
        ));
    }
    if !boundary {
        let tip = engine
            .verified_clients()
            .get(&engine.latest_round())
            .ok_or_else(|| io::Error::other("missing verified checkpoint client"))?;
        let pair = replay_parent_projection(&tip.block.header.parent).comparison_words;
        if pair != engine.hardfork_pair() {
            return Err(io::Error::other("checkpoint client hardfork mismatch"));
        }
    }
    if !nv_state::has_stakes(engine)
        || engine.l1_validators().members.is_empty()
        || !engine.epochs().rows().iter().any(|(round, row)| {
            *round <= engine.latest_round()
                && row
                    .active
                    .keys()
                    .any(|owner| engine.validators().validators.contains_key(owner))
        })
    {
        return Err(io::Error::other(
            "checkpoint lacks validator or stake history",
        ));
    }
    Ok(())
}

// #115 0x2addc67. Only the configured-root path is enabled here.
// A local engine at the fork boundary may have no timestamped client.
// Treat that as unknown age, requiring a status round. Neither adapter
// implements the scheduled freeze transition during gossip admission.
fn status_plan(
    mut checkpoint: LocalAbciCheckpoint,
    time: Option<AdmittedTimestamp>,
    config: &GossipConfigInner,
) -> io::Result<LocalStatusPlan> {
    if checkpoint
        .scheduled_freeze_height
        .is_some_and(|h| h <= checkpoint.height)
    {
        return Err(io::Error::other("checkpoint at or past scheduled freeze"));
    }
    let age = match time {
        None => Duration::MAX,
        Some(t) => {
            let secs = crate::client_block_sync::client_timestamp_unix_seconds(t)
                .map_err(io::Error::other)?;
            let at = chrono::DateTime::from_timestamp(secs, t.nanoseconds)
                .ok_or_else(|| io::Error::other("invalid checkpoint time"))?;
            utc_now()
                .signed_duration_since(at.naive_utc())
                .to_std()
                .unwrap_or_default()
        }
    };
    let roots: Vec<_> = config.root_ips().collect();
    Ok(checkpoint.prepare(age, Some(&roots), Vec::new))
}

impl CheckpointSync {
    /// A local check-reachability on a sync directory must reopen the same
    /// version. Directories without metadata retain normal offline semantics.
    pub fn inspect(chain: ChainName, dir: &Path) -> io::Result<NodeEngine> {
        let Some(version) = signed_version(chain.into(), dir)? else {
            return NodeEngine::inspect(chain, dir).map_err(io::Error::other);
        };
        inspect_sync(chain, dir, version)
    }

    /// Reject missing or incompatible state before opening the writable store.
    /// A dry run does not create the directory, take a RocksDB lock or dial.
    pub fn open(
        chain: ChainName,
        dir: &Path,
        config: &GossipConfigInner,
        dry_run: bool,
        check_status: impl FnOnce(LocalStatusPlan) -> io::Result<()>,
    ) -> io::Result<Option<Self>> {
        if !matches!(chain, ChainName::Mainnet | ChainName::Testnet) || config.chain != chain.into()
        {
            return Err(io::Error::other("sync requires Testnet or Mainnet"));
        }
        let (version, signed) = startup_version(config, dir)?;
        let inspected = inspect_sync(chain, dir, version)?;
        validate(&inspected)?;
        // Only unsigned, loopback-only fixtures omit release admission.
        if signed {
            let [version, round] = inspected.hardfork_pair();
            let position = LocalAbciCheckpoint {
                height: inspected.latest_height(),
                round: inspected.latest_round(),
                hardfork_height: inspected.initial_height(),
                hardfork: net_utils::Hardfork { version, round },
                scheduled_freeze_height: inspected.freeze_height(),
            };
            let time = inspected
                .verified_clients()
                .get(&position.round)
                .map(|tip| tip.block.header.timestamp);
            let plan = status_plan(position, time, config)?;
            if !dry_run {
                check_status(plan)?;
            }
        }
        if dry_run {
            return Ok(None);
        }
        let identity = |e: &NodeEngine| {
            (
                e.latest_height(),
                e.latest_round(),
                e.hardfork_pair(),
                e.abci_state_root(),
            )
        };
        let expected = identity(&inspected);
        drop(inspected);
        let lock = crate::offline::lock(dir).map_err(io::Error::other)?;
        if startup_version(config, dir)? != (version, signed) {
            return Err(io::Error::other("node metadata changed during startup"));
        }
        // Repeat under the writer lock before opening any native shard.
        let locked = inspect_sync(chain, dir, version)?;
        validate(&locked)?;
        if expected != identity(&locked) {
            return Err(io::Error::other("checkpoint changed during startup"));
        }
        drop(locked);
        let engine = NodeEngine::open_or_restore(chain, dir).map_err(io::Error::other)?;
        validate(&engine)?;
        if expected != identity(&engine) {
            return Err(io::Error::other("checkpoint changed during startup"));
        }
        QcFollower::from_state(&Arc::new(RwLock::new(engine)), Vec::new())
            .map(|follower| Self {
                follower,
                _lock: lock,
            })
            .map(Some)
            .ok_or_else(|| io::Error::other("missing consensus snapshot"))
    }

    /// Start a fresh per-connection session at the last durable round.
    pub fn tip(&self) -> (u64, [u64; 2]) {
        let round = self.follower.engine.read().unwrap().latest_round();
        let pair = self.follower.consensus.lock().unwrap().context.pair;
        (round, pair)
    }

    /// 0x5a82d3c and 0x5a897e0. A single step may complete a batch while
    /// draining an RPC page or while processing the retained live row.
    pub fn step<'a>(
        &mut self,
        replay: NvReplay<'a>,
        query: impl FnOnce(u64, u64, Duration) -> Result<BootstrapReply, NodeError>,
    ) -> Result<(ControlFlow<ReplayOutcome, NvReplay<'a>>, Option<Applied>), SyncFailure> {
        // A checkpoint at the fork boundary has a zero predecessor. After
        // that boundary the engine checks its persisted verified tip again.
        let parent = self
            .follower
            .engine
            .read()
            .unwrap()
            .last_verified_block_digest()
            .unwrap_or([0; 32]);
        let (flow, clients) = admit(
            replay,
            query,
            &self.follower.consensus,
            ParentAnchor::Digest(parent),
        )?;
        if clients.is_empty() {
            return Ok((flow, None));
        }
        self.follower
            .execute(clients, None)
            .map_err(|e| SyncFailure::Stop(io::Error::other(e)))?
            .map_err(|refusal| match refusal {
                Refusal::Blocks(e) | Refusal::Claim(e) => SyncFailure::Stop(io::Error::other(e)),
                Refusal::Storage(e) => SyncFailure::Stop(io::Error::other(format!(
                    "cannot store the checkpoint: {e}"
                ))),
            })?;
        let engine = self.follower.engine.read().unwrap();
        Ok((
            flow,
            Some(Applied {
                height: engine.latest_height(),
                round: engine.latest_round(),
                root: engine.abci_state_root_hex(),
                frozen: engine.is_frozen(),
            }),
        ))
    }
}

// INFERRED #115 RE-012-peer-ingress. At 0x4facdd8 the first row
// has a required round but no previous Block fingerprint. Only named
// checkpoints with an independent root check may use that entry path.
#[derive(Clone, Copy)]
enum ParentAnchor {
    Digest([u8; 32]),
    Certified,
}

// Shared wire proof path for native verification and local engine replay.
fn admit<'a>(
    replay: NvReplay<'a>,
    query: impl FnOnce(u64, u64, Duration) -> Result<BootstrapReply, NodeError>,
    consensus: &std::sync::Mutex<NvExecution<NvProposers>>,
    parent: ParentAnchor,
) -> Result<(ControlFlow<ReplayOutcome, NvReplay<'a>>, Vec<Client>), SyncFailure> {
    let mut batch = Batch::default();
    let result = replay.step(
        query,
        consensus,
        &mut batch,
        crate::gossip::verify_execution,
    );
    if batch.stalled {
        return Err(SyncFailure::Stop(io::Error::other(
            "checkpoint stake history is not ready",
        )));
    }
    // #115 0x5a87d54 stops on local client-block send failure (tag 57).
    // Other replay errors take the disconnected path at 0x5a87a05.
    let flow = result.map_err(|error| {
        let reason = format!("NV admission: {error:?}");
        match error {
            NvStreamError::Node(NodeError::NvStreamClientBlockSend(_)) => {
                SyncFailure::Stop(io::Error::other(reason))
            }
            _ => SyncFailure::Disconnect(reason),
        }
    })?;
    let Some(first) = batch.clients.first() else {
        return Ok((flow, batch.clients));
    };
    // The batch is released only after the signed Block gate has
    // checked the selected QC, including on the timeout arm. Never use
    // this value as a verifier input before that gate.
    let found = client_parent_hash(&first.block.header.parent);
    let extends = match parent {
        ParentAnchor::Digest(expected) => found == expected,
        ParentAnchor::Certified => found != [0; 32],
    };
    if !extends {
        return Err(SyncFailure::Disconnect(
            "batch does not extend the checkpoint digest".into(),
        ));
    }
    Ok((flow, batch.clients))
}

// NvStream publishes only complete proof-terminated batches. This adapter
// has no parallel execution worker to advance the watermark during a wait.
// Stop on a wait instead of spinning or relaxing the checkpoint's quorum.
#[derive(Default)]
struct Batch {
    clients: Vec<Client>,
    stalled: bool,
}

impl NvStreamIo for Batch {
    fn now(&mut self) -> NaiveDateTime {
        utc_now()
    }
    fn closed(&mut self) -> bool {
        self.stalled
    }
    fn override_fraction(&mut self) -> Option<f64> {
        None
    }
    fn warn(&mut self, _: ExecutionWait) {}
    fn wait(&mut self, _: Duration) {
        self.stalled = true;
    }
    fn send(&mut self, client: Client) -> bool {
        self.clients.push(client);
        true
    }
}
