//! INFERRED #115 RE-012-peer-ingress, entire module. The opt-in CLI, local
//! budgets, strict projection and publication layout are integration choices.
//! The optional signed release pins a version for reading, never execution.
mod policy;
mod receipt;
pub(super) mod release;
pub(super) use receipt::resume;

use super::{Timed, callbacks, dial, gossip_error};
use bincode_fork::{encode_to_vec, standard};
use global_constants::ChainName;
use hl_node::{
    checkpoint_root::{Node115RootReport, evm_db_lt_hashes as evm},
    cli::{CatchUpRequest, CheckpointHandoff},
    engine::format_hex_32,
    gossip::NativeEvmCheckpointStore,
};
use net_utils::{
    AbciStreamGreeting, EvmKvsMsg, TcpError,
    tcp::{read_bincode_frame, write_bincode_frame},
};
use node_runtime::{
    Chain, EvmCheckpointHome, GossipConfigInner, NodeError, StateQuorum,
    connections::AdmittedState, state_signature_quorum,
};
use node115_abci::lt_hash::LtHashes;
use node115_abci::state::{
    named_checkpoint_typed::decode_named_checkpoint, state_file::read_state_file,
};
use node115_db::db_home::DbHome;
use node115_rocksdb_checkpoint::NativeShardKvStore;
use serde_json::json;
use std::{
    fs,
    hash::{BuildHasher, Hasher, RandomState},
    io::{self, Read, Write},
    net::{Ipv4Addr, TcpStream},
    num::NonZeroU64,
    os::unix::fs::DirBuilderExt,
    path::Path,
    time::{Duration, Instant},
};

// The greeting remains memory-resident. EVM receipt and recheck
// stream pages and rows independently of that allocation.
pub(super) const DEFAULT_STATE_BYTES: u64 = 256 << 20;
pub(super) const MAX_STATE_BYTES: u64 = EvmCheckpointHome::STATE_GREETING_LIMIT;
pub(super) struct Limits {
    pub state: u64,
    pub evm: u64,
}
// INFERRED #115 RE-012-peer-ingress. Keep the old disk budget unless
// explicitly changed. 0x2adb117..0x2adb121 requires total < 100 GB.
pub(super) const DEFAULT_EVM_BYTES: u64 = 256 << 20;
pub(super) const MAX_EVM_BYTES: u64 = 99_999_999_999;
struct Continuation {
    socket: TcpStream,
}

// INFERRED #115 RE-012-peer-ingress. The state (0x2ad7d5f -> 0x2b68770)
// and EVM (0x2ad9416) readers both enable the 40 s five-byte header.
// 0x2b799fc / 0x2b79a72 start a new 20 s timer per 4,000,000 bytes.
// Short reads consume the current timer. The decoder owns frame boundaries.
struct StartupFrame<'a> {
    chunk: Timed<'a>,
    remaining: usize,
    deadline: Instant,
}

impl<'a> StartupFrame<'a> {
    fn new(socket: &'a TcpStream, deadline: Instant) -> Self {
        Self {
            chunk: Timed(
                socket,
                deadline.min(Instant::now() + Duration::from_secs(40)),
            ),
            remaining: 5,
            deadline,
        }
    }
}

impl Read for StartupFrame<'_> {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        if bytes.is_empty() {
            return Ok(0);
        }
        if self.remaining == 0 {
            self.chunk.1 = self.deadline.min(Instant::now() + Duration::from_secs(20));
            self.remaining = 4_000_000;
        }
        let size = self.remaining.min(bytes.len());
        let n = self.chunk.read(&mut bytes[..size])?;
        self.remaining -= n;
        Ok(n)
    }
}

impl Continuation {
    fn page(&self, limit: u64, deadline: Instant) -> Result<EvmKvsMsg, String> {
        let mut frame = StartupFrame::new(&self.socket, deadline);
        read_bincode_frame(&mut frame, limit, limit, Some(limit)).map_err(|e| e.to_string())
    }
}

// INFERRED #115 RE-012-peer-ingress. One deadline per selected root.
// Only a decoded reply keeps the outbound socket.
fn state_attempt(
    req: CatchUpRequest,
    bind: Option<Ipv4Addr>,
    left: Duration,
    deadline: Instant,
) -> Result<(AbciStreamGreeting, TcpStream), TcpError> {
    let socket = dial(req.peer, bind, left).map_err(TcpError::Connect)?;
    eprintln!("{} TCP connected, awaiting state greeting", req.peer);
    let limit = req.reply_limit.min(MAX_STATE_BYTES);
    socket.set_nodelay(true).map_err(TcpError::Io)?;
    // 0x2b6847a supplies an inactive override, selecting 20 s at 0x2b7b291.
    let until = deadline.min(Instant::now() + Duration::from_secs(20));
    write_bincode_frame(&mut Timed(&socket, until), req.greeting, req.peer.port())?;
    let mut frame = StartupFrame::new(&socket, deadline);
    let greeting = read_bincode_frame(&mut frame, limit, limit, Some(limit))?;
    Ok((greeting, socket))
}

fn exchange(
    req: CatchUpRequest,
    listeners: &callbacks::Listeners,
) -> Result<(AbciStreamGreeting, Continuation), NodeError> {
    listeners.select(*req.peer.ip());
    let bind = listeners.local();
    let deadline = Instant::now() + req.timeout;
    // 0x2b68281, 0x2b68690, 0x2b68843 and 0x2b68975. Decoded
    // refusals go back to admission, never through transport retry.
    let (greeting, socket) = loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(NodeError::PeerTimeout);
        }
        let error = match state_attempt(req, bind, left, deadline) {
            Ok(reply) => break reply,
            // Preserve the local wire, decompression and allocation guards.
            Err(error @ TcpError::BincodeDecode(bincode_fork::DecodeError::LimitExceeded)) => {
                return Err(gossip_error(error));
            }
            Err(
                error @ (TcpError::Connect(_)
                | TcpError::Write(_)
                | TcpError::Read(_)
                | TcpError::BincodeDecode(_)),
            ) => error,
            Err(error) => return Err(gossip_error(error)),
        };
        // 0x2b68b26..0x2b68baf. Keep the original 60 s outer deadline
        // across the 2 s delay and redial, distinct from root rotation.
        let remaining = deadline.saturating_duration_since(Instant::now());
        eprintln!("{} state greeting exchange failed: {error}", req.peer);
        std::thread::sleep(remaining.min(Duration::from_secs(2)));
    };
    Ok((greeting, Continuation { socket }))
}

// Share the live and saved Kind0 admission decisions. The policy comes
// from a chain-authenticated cache or download, never from the greeting.
fn quorum<'a>(
    chain: Chain,
    curve: &'a node115_consensus::RecoveryContext,
    maps: Option<&'a node_runtime::GossipArtifacts>,
) -> impl Fn(&node_runtime::StateVote, StateQuorum<'_>) -> bool + 'a {
    let lists = state_signature_quorum(chain, curve);
    move |vote, evidence| match evidence {
        StateQuorum::Maps { .. } => match maps {
            Some(policy) if policy.chain() == chain => policy.state_quorum(curve)(vote, evidence),
            _ => {
                eprintln!("map quorum requires signed node_artifact_2.json");
                false
            }
        },
        _ => lists(vote, evidence),
    }
}

pub(super) fn run(
    config: GossipConfigInner,
    bind: Option<Ipv4Addr>,
    out: &Path,
    dry: bool,
    selection: Option<&str>,
    verify: Option<(ChainName, NonZeroU64)>,
    limits: Limits,
) -> Result<(), NodeError> {
    let Limits {
        state: state_limit,
        evm: evm_limit,
    } = limits;
    let chain = config.chain;
    if !matches!(chain, Chain::Testnet | Chain::Mainnet) {
        return Err(gossip_error(
            "startup signature checks require Testnet or Mainnet",
        ));
    }
    if out.as_os_str().is_empty() || out.try_exists().map_err(gossip_error)? {
        return Err(gossip_error("--bootstrap-gossip requires a new directory"));
    }
    let count = config.root_ips().len();
    if count == 0 {
        return Err(gossip_error("no startup peers"));
    }
    let remote = !dry && config.root_ips().any(|ip| !ip.is_loopback());
    let release = selection
        .map(|s| release::Release::load(chain, s, remote))
        .transpose()?;
    let next = match (verify, release.as_ref()) {
        (Some((chain, count)), Some(record)) => Some((chain, record.index(), count)),
        (Some(_), None) => return Err(gossip_error("first batch requires a signed release")),
        (None, _) => None,
    };
    if let Some(record) = &release {
        eprintln!(
            "signed release index={} hardfork={}",
            record.index(),
            record.version()
        );
    }
    let maps = policy::load(chain, remote)?;
    if let Some(policy) = &maps {
        let current = policy.snapshot();
        eprintln!(
            "signed node-artifact-2 index={} signers={}",
            current.index,
            current.signers.len()
        );
    }
    let discovery = if config.try_new_peers {
        "one-hop"
    } else {
        "off"
    };
    eprintln!(
        "startup gossip: requested_chain={} roots={count} signed_map_policy={} dry_run={dry} discovery={discovery} state_limit={state_limit} evm_limit={evm_limit}",
        chain.as_str(),
        maps.is_some()
    );
    if dry {
        return Ok(());
    }
    let curve = &node115_consensus::verification_primitives().curve;
    let mut search = super::discovery::Search::default();
    let listeners = callbacks::Listeners::open(bind)
        .map_err(|e| NodeError::Config(format!("gossip bind: {e}")))?;
    let snapshot = restore_from_roots(
        config.clone(),
        out,
        release.as_ref(),
        evm_limit,
        |ip| search.for_state(&config, ip, bind),
        |mut req| {
            req.reply_limit = req.reply_limit.min(state_limit);
            exchange(req, &listeners)
        },
        quorum(chain, curve, maps.as_ref()),
        std::thread::sleep,
    )?;
    // INFERRED #115 RE-012-peer-ingress. Preserve the original roots
    // for freshness and share one discovery budget across both searches.
    finish(
        snapshot,
        out,
        &config,
        &listeners,
        search,
        next,
        &mut io::stdout().lock(),
    )
    .map_err(|error| {
        gossip_error(format!(
            "checkpoint already published at {}: {error}",
            out.join("verified").display()
        ))
    })
}

// INFERRED #115 RE-012-peer-ingress. Preserve the quorum-admitted payload
// across the state-to-stream handoff. Release the state socket first.
// Return checks run independently across admission and the new greeting.
#[derive(Debug)]
struct Published {
    receipt: serde_json::Value,
    state: AdmittedState,
}

fn finish(
    snapshot: Published,
    out: &Path,
    config: &GossipConfigInner,
    listeners: &callbacks::Listeners,
    search: super::discovery::Search,
    next: Option<(ChainName, u64, NonZeroU64)>,
    writer: &mut impl Write,
) -> io::Result<()> {
    writeln!(writer, "{}", snapshot.receipt)?;
    writer.flush()?;
    let Some((chain, index, count)) = next else {
        return Ok(());
    };
    // The launch selected the signed index. Neither the receipt nor an
    // untrusted peer may supply it. Preserve the checkpoint on later errors.
    let state = receipt::from_admitted(
        chain,
        &out.join("verified"),
        snapshot.state,
        None,
        None,
        index,
        None,
    )?;
    super::check_status(state.status_plan(config)?, listeners.local(), false)?;
    super::observe(
        config,
        None,
        super::Mode::Stream(Some(count)),
        listeners,
        search,
        Some(super::Source::Native(Box::new(state))),
        None,
        writer,
    )
}

// #115 0x2ada503, 0x2ada676, 0x2ada7d1 and 0x2adbc85. A failed
// restore also reaches the retry delay and shuffled queue. One pass
// includes admitted referrals. Local storage failures are terminal.
fn restore_from_roots(
    config: GossipConfigInner,
    out: &Path,
    release: Option<&release::Release>,
    evm_limit: u64,
    mut discover: impl FnMut(Ipv4Addr) -> Result<Vec<net_utils::PeerEntry>, NodeError>,
    mut request: impl FnMut(CatchUpRequest) -> Result<(AbciStreamGreeting, Continuation), NodeError>,
    check: impl Fn(&node_runtime::StateVote, StateQuorum<'_>) -> bool,
    mut wait: impl FnMut(Duration),
) -> Result<Published, NodeError> {
    let chain = config.chain;
    let mut remaining = config.root_ips().len();
    let try_new = config.try_new_peers;
    let handoff = CheckpointHandoff::Missing(config);
    let mut peers = handoff.catch_up_peers().expect("missing checkpoint");
    while remaining != 0 {
        remaining -= 1;
        let mut selected = None;
        let mut continuation = None;
        let admitted = peers
            .request_state(
                || RandomState::new().build_hasher().finish(),
                |req| {
                    selected = Some(*req.peer.ip());
                    let (reply, stream) = request(req)?;
                    continuation = Some(stream);
                    Ok(reply)
                },
                &check,
            )
            .ok_or_else(|| gossip_error("empty startup queue"))?;
        let restore_error = match admitted {
            Ok(state) => {
                let stream = continuation.take().ok_or(NodeError::PeerTimeout)?;
                let deadline = Instant::now() + Duration::from_secs(600);
                match restore(out, chain, state, release, evm_limit, |limit| {
                    stream.page(limit, deadline)
                }) {
                    Err(
                        error @ (NodeError::EvmKvsRead(_)
                        | NodeError::AbciStateDeserialize(_)
                        | NodeError::L1HashHeightMismatch { .. }
                        | NodeError::Chain
                        | NodeError::AbciDigestMismatch { .. }),
                    ) => {
                        // Never reuse or delete a previous attempt's leftovers.
                        match out.symlink_metadata() {
                            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                            _ => return Err(error),
                        }
                        Some(error)
                    }
                    result => return result,
                }
            }
            Err(err @ NodeError::Config(_)) => return Err(err),
            Err(err) => {
                eprintln!("state request failed: {err}");
                if matches!(err, NodeError::PeerRateLimit) {
                    selected = None;
                }
                None
            }
        };
        // Admission can reject a fully decoded greeting. Release the
        // outgoing socket before the Peers exchange.
        drop(continuation);
        // 0x2adac5f..0x2adacc4 sends tag 1 to the failed peer. Only
        // configured roots can supply candidates under the CLI policy.
        if let Some(ip) = selected.filter(|_| try_new) {
            match discover(ip) {
                Ok(rows) => remaining += peers.append_state_peers(rows),
                Err(err) => eprintln!("{ip} startup discovery failed: {err}"),
            }
        }
        if let Some(error) = restore_error {
            if remaining == 0 {
                return Err(error);
            }
            eprintln!("state restore failed: {error}");
        }
        if remaining != 0 {
            wait(Duration::from_secs(5));
        }
    }
    Err(gossip_error(
        "no configured peer supplied an admitted state",
    ))
}

// Reject keys that the root scanner would skip and require the strictly
// increasing order produced by #115's inclusive resume scan (0x2b202ab).
struct PageBudget {
    limit: u64,
    bytes: u64,
    last: Vec<u8>,
}

impl PageBudget {
    fn new(limit: u64) -> Self {
        Self {
            limit: limit.min(MAX_EVM_BYTES),
            bytes: 0,
            last: Vec::new(),
        }
    }

    fn check(&mut self, msg: &EvmKvsMsg) -> Result<(), String> {
        if let EvmKvsMsg::Batch(rows) = msg {
            if rows.is_empty() {
                return Err("empty kv batch".into());
            }
            for (k, v) in rows {
                self.row(&k.0, &v.0, None)?;
            }
        }
        Ok(())
    }

    fn row(
        &mut self,
        key: &[u8],
        value: &[u8],
        hashes: Option<&mut LtHashes>,
    ) -> Result<(), String> {
        // 0x2adb007..0x2adb03e. Charge the two slice descriptors
        // and their payloads. Both the wire and database walks use this.
        self.bytes = self
            .bytes
            .saturating_add(32)
            .saturating_add(key.len() as u64)
            .saturating_add(value.len() as u64);
        if self.bytes > self.limit {
            return Err("local EVM budget exceeded".into());
        }
        if key <= self.last.as_slice() {
            return Err("unordered EVM key".into());
        }
        hl_node::abci_state_file::check_evm_row(key, value, hashes)?;
        self.last.clear();
        self.last.extend_from_slice(key);
        Ok(())
    }
}

// INFERRED #115 RE-012-peer-ingress. Hash the actual persisted rows
// on both publication and restart, without materializing three vectors
// or accepting a row that the prefix-only hash builder would skip.
fn persisted_hashes(dir: &Path, height: u64) -> std::io::Result<LtHashes> {
    let home = DbHome::new(dir).map_err(std::io::Error::other)?;
    let mut hashes = LtHashes::default();
    // The local limit governs new writes. On restart the authenticated
    // pair must be readable without trusting a limit from receipt.json.
    let mut budget = PageBudget::new(MAX_EVM_BYTES);
    NativeShardKvStore::visit_evm_receipt(&home, height, |k, v| {
        budget
            .row(k, v, Some(&mut hashes))
            .map_err(std::io::Error::other)
    })?;
    Ok(hashes)
}

// The native receiver may delete an existing height. Give it only a new
// private tree. Publish the whole pair with one rename after the final check.
fn restore(
    out: &Path,
    chain: Chain,
    state: AdmittedState,
    release: Option<&release::Release>,
    evm_limit: u64,
    mut read: impl FnMut(u64) -> Result<EvmKvsMsg, String>,
) -> Result<Published, NodeError> {
    let height = state.height;
    let bytes = &state.serialized_state.0;
    let named = decode_named_checkpoint(bytes)
        .map_err(|e| NodeError::AbciStateDeserialize(e.to_string()))?;
    if named.locus.ctx.height != height {
        return Err(NodeError::L1HashHeightMismatch {
            expected: height,
            found: named.locus.ctx.height,
        });
    }
    if Chain::from(named.locus.chn) != chain {
        return Err(NodeError::Chain);
    }
    if let Some(record) = release {
        record.check(chain, named.locus.ctx.hardfork.version)?;
    }
    drop(named);
    fs::DirBuilder::new()
        .mode(0o700)
        .create(out)
        .map_err(gossip_error)?;
    let stage = out.join(".incoming");
    let result = (|| {
        fs::create_dir(&stage).map_err(gossip_error)?;
        let path = stage.canonicalize().map_err(gossip_error)?;
        let home = EvmCheckpointHome(
            path.to_str()
                .ok_or_else(|| gossip_error("non-UTF8 path"))?
                .to_owned(),
        );
        let mut store = NativeEvmCheckpointStore::new(&home).map_err(gossip_error)?;
        let mut budget = PageBudget::new(evm_limit);
        // The native receiver uses EvmKvsRead for failed local opens
        // and writes too. Retry only errors raised by the input callback.
        let mut bad_input = false;
        let evm_bytes = home
            .receive_from(
                height,
                |limit| {
                    let page = read(limit).and_then(|msg| {
                        budget.check(&msg)?;
                        Ok(msg)
                    });
                    bad_input = page.is_err();
                    page
                },
                &mut store,
            )
            .map_err(|error| {
                if bad_input {
                    error
                } else {
                    gossip_error(error)
                }
            })?;
        let hashes = persisted_hashes(&path, height).map_err(gossip_error)?;
        let frame = read_state_file(bytes).map_err(gossip_error)?;
        let report =
            Node115RootReport::from_state_file_extended_with_evm_lt_hashes(&frame, Some(&hashes))
                .map_err(|e| gossip_error(format!("checkpoint projection failed: {e:?}")))?;
        if report.height() != height || report.missing_locus_children().next().is_some() {
            return Err(gossip_error("incomplete or inconsistent Locus projection"));
        }
        let computed = report.compute_state_root().map_err(gossip_error)?;
        if computed != state.abci_digest {
            return Err(NodeError::AbciDigestMismatch {
                computed,
                quorum: state.abci_digest,
            });
        }
        let mut receipt = json!({"kind": "startup_checkpoint", "chain": chain.as_str(), "height": height,
             "abci_digest": format_hex_32(&computed), "l1_hash": format_hex_32(&state.l1_hash),
             "evm_bytes": evm_bytes, "state_bytes": bytes.len(), "executed": false});
        if let Some(record) = release {
            fs::write(
                stage.join(node_runtime::artifact::NODE_METADATA_FILENAME),
                record.bytes(),
            )
            .map_err(gossip_error)?;
            receipt["release_index"] = json!(record.index());
            receipt["release_hardfork"] = json!(record.version());
        }
        fs::write(stage.join("state.rmp"), bytes).map_err(gossip_error)?;
        fs::write(
            stage.join("lt_hashes.json"),
            evm::encode_lt_hashes_sidecar(&hashes).map_err(gossip_error)?,
        )
        .map_err(gossip_error)?;
        fs::write(
            stage.join("greeting_hash.bin"),
            encode_to_vec(&*state.hash, standard()).map_err(gossip_error)?,
        )
        .map_err(gossip_error)?;
        fs::write(stage.join("receipt.json"), receipt.to_string()).map_err(gossip_error)?;
        fs::rename(&stage, out.join("verified")).map_err(gossip_error)?;
        Ok(receipt)
    })();
    if result.is_err() {
        let _ = fs::remove_dir_all(&stage);
        let _ = fs::remove_dir(out);
    }
    result.map(|receipt| Published { receipt, state })
}

#[cfg(test)]
mod tests {
    use super::*;
    use bincode_fork::ByteVec;
    use net_utils::GreetingHash;
    use node115_abci::{abci_hash::compute_linked_l1_digest, lt_hash::LtHashes};

    mod handoff;

    #[test]
    fn referrals_extend_only_the_unconsumed_startup_queue() {
        let ip = |n| Ipv4Addr::new(127, 0, 0, n);
        let row = |n, flag| net_utils::PeerEntry {
            ip: ip(n),
            is_validator: flag,
            value: 0,
        };
        for enabled in [false, true] {
            let mut config =
                GossipConfigInner::default_for_chain(Chain::Testnet, vec![ip(1), ip(2)]).unwrap();
            config.try_new_peers = enabled;
            let handoff = CheckpointHandoff::Missing(config);
            let mut peers = handoff.catch_up_peers().unwrap();
            assert_eq!(peers.select_peer(|| 0).unwrap().0, ip(2));
            assert_eq!(peers.append_state_peers(vec![]), 0);
            let rows = vec![row(3, true), row(4, false), row(3, false), row(4, true)];
            assert_eq!(peers.append_state_peers(rows), usize::from(enabled));
            if enabled {
                assert_eq!(peers.select_peer(|| 0).unwrap().0, ip(4));
            }
            for n in [1, 2, 1] {
                assert_eq!(peers.select_peer(|| 0).unwrap(), (ip(n), Chain::Testnet));
            }
        }
    }

    const BLOB: &[u8] = include_bytes!(
        "../../../../research/work-items/RE-009-node115-abci-named-checkpoint/populated.rmp"
    );

    fn row() -> EvmKvsMsg {
        let key = [b"Ea".as_slice(), &[9; 20]].concat();
        EvmKvsMsg::Batch(vec![(ByteVec(key), ByteVec(vec![0x80]))])
    }

    #[test]
    fn state_frame_refreshes_only_after_a_header_or_complete_chunk() {
        let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let mut writer = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let socket = listener.accept().unwrap().0;
        let start = Instant::now();
        let outer = start + Duration::from_secs(60);
        let mut frame = StartupFrame::new(&socket, outer);
        let header = frame.chunk.1;
        assert!((header - start).as_secs() == 40);
        let send = std::thread::spawn(move || {
            writer.write_all(&[0; 5]).unwrap();
            writer.write_all(&vec![7; 4_000_000]).unwrap();
            writer.write_all(&[8]).unwrap();
        });
        frame.read_exact(&mut [0; 2]).unwrap();
        frame.read_exact(&mut [0; 3]).unwrap();
        assert_eq!(frame.chunk.1, header);
        frame.read_exact(&mut [0; 1]).unwrap();
        let first = frame.chunk.1;
        assert!(first < header);
        assert!(first >= start + Duration::from_secs(20));
        let mut rest = vec![0; 3_999_999];
        frame.read_exact(&mut rest).unwrap();
        assert_eq!(rest[rest.len() - 1], 7);
        assert_eq!(frame.chunk.1, first);
        let mut last = [0];
        frame.read_exact(&mut last).unwrap();
        assert_eq!(last, [8]);
        assert!(frame.chunk.1 > first && frame.chunk.1 <= outer);
        send.join().unwrap();
        // Even a fresh header or write cannot extend an expired root.
        let mut expired = StartupFrame::new(&socket, start);
        assert_eq!(
            expired.read(&mut last).unwrap_err().kind(),
            io::ErrorKind::TimedOut
        );
        assert_eq!(
            Timed(&socket, start).write(&last).unwrap_err().kind(),
            io::ErrorKind::TimedOut
        );
    }

    #[test]
    fn evm_page_socket_uses_separate_header_and_body_deadlines() {
        use std::net::{Ipv4Addr, TcpListener};
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let sample = |wire: &[u8], outer: u64, done: bool| {
            let mut sender = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
            let reader = Continuation {
                socket: listener.accept().unwrap().0,
            };
            sender.write_all(wire).unwrap();
            drop(sender);
            let result = reader.page(4_000_000, Instant::now() + Duration::from_secs(outer));
            if done {
                assert!(matches!(result, Ok(EvmKvsMsg::Done)));
            } else {
                assert!(result.is_err());
            }
            reader.socket.read_timeout().unwrap().unwrap().as_secs_f64()
        };
        let header = sample(&[0, 0, 0], 90, false);
        let body = sample(&[0, 0, 0, 3, 0, 0], 90, false);
        let complete = sample(&[0, 0, 0, 1, 0, 1], 90, true);
        let outer = sample(&[0, 0, 0, 1, 0, 1], 3, true);
        println!("EVM read timeouts in seconds: {header} {body} {complete} {outer}");
        // SO_RCVTIMEO rounds to the host timer resolution.
        for (actual, expected) in [(header, 40.), (body, 20.), (complete, 20.), (outer, 3.)] {
            assert!((actual - expected).abs() < 0.5);
        }
    }

    // Only in this test binary. Exercise post-admission code without
    // private chain signers. The process test rejects these empty lists.
    fn admitted() -> AdmittedState {
        admitted_blob(BLOB)
    }

    fn admitted_blob(blob: &[u8]) -> AdmittedState {
        admitted_at(blob, 14)
    }

    fn admitted_at(blob: &[u8], height: u64) -> AdmittedState {
        let mut hashes = LtHashes::default();
        hashes
            .accounts_hash
            .mix_in(&evm::encode_account_row(&[9; 20], &[0x80]).unwrap());
        admitted_with_evm(blob, height, &hashes)
    }

    fn admitted_with_evm(blob: &[u8], height: u64, hashes: &LtHashes) -> AdmittedState {
        let frame = read_state_file(blob).unwrap();
        let report =
            Node115RootReport::from_state_file_extended_with_evm_lt_hashes(&frame, Some(hashes))
                .unwrap();
        assert_eq!(report.height(), height);
        let last = report.compute_state_root().unwrap();
        let first = compute_linked_l1_digest(blob, &last);
        EvmCheckpointHome::admit_state_reply(
            AbciStreamGreeting::Kind0 {
                blob: ByteVec(blob.to_vec()),
                height,
                hash: Box::new(GreetingHash::Signatures {
                    first,
                    last,
                    left: vec![],
                    right: vec![],
                }),
            },
            |vote, evidence| {
                vote.height == height
                    && vote.l1_hash == first
                    && matches!(evidence, StateQuorum::Left([]) | StateQuorum::Right([]))
            },
        )
        .unwrap()
    }

    #[test]
    fn paired_snapshot_checks_release_before_pages_and_saves_original_signed_bytes() {
        let out = std::env::temp_dir().join(format!("hl-startup-release-{}", std::process::id()));
        let doc = include_bytes!("../../../../artifacts/node/115/node_metadata.json");
        let release = release::Release::authenticate(Chain::Mainnet, 115, doc.to_vec()).unwrap();
        let mut named = decode_named_checkpoint(BLOB).unwrap();
        named.locus.chn = global_constants::ChainName::Mainnet;
        let receive = |bytes: &[u8], read| {
            restore(
                &out,
                Chain::Mainnet,
                admitted_blob(bytes),
                Some(&release),
                DEFAULT_EVM_BYTES,
                read,
            )
        };
        let error = receive(&named.encode().unwrap(), |_: u64| {
            panic!("read before fork check")
        })
        .unwrap_err();
        assert!(error.to_string().contains("hardfork version"), "{error}");
        assert!(!out.exists());
        named.locus.ctx.hardfork.version = 109;
        // The first valid row costs 55. Refuse before asking for Done,
        // remove staging and allow a fresh restore at exactly 55.
        let mut first = Some(row());
        let error = restore(
            &out,
            Chain::Mainnet,
            admitted_blob(&named.encode().unwrap()),
            Some(&release),
            54,
            |_| Ok(first.take().expect("read past the local budget")),
        )
        .unwrap_err();
        assert!(matches!(error, NodeError::EvmKvsRead(ref why) if why.contains("budget")));
        assert!(!out.exists());
        let mut msgs = [row(), EvmKvsMsg::Done].into_iter();
        let saved = restore(
            &out,
            Chain::Mainnet,
            admitted_blob(&named.encode().unwrap()),
            Some(&release),
            55,
            |_| Ok(msgs.next().unwrap()),
        )
        .unwrap();
        assert_eq!(saved.receipt["release_index"], 115);
        assert_eq!(saved.receipt["release_hardfork"], 109);
        assert_eq!(
            fs::read(out.join("verified/node_metadata.json")).unwrap(),
            doc
        );
        fs::remove_dir_all(out).unwrap();
    }

    #[test]
    fn joined_snapshot_reopens_the_marked_db_and_publishes_the_checked_pair_once() {
        let out = std::env::temp_dir().join(format!("hl-startup-pair-{}", std::process::id()));
        let state = admitted();
        let expected = state.abci_digest;
        use net_utils::{
            gossip::{BroadcastGroup, TcpGreeting, TcpId},
            tcp::write_bincode_frame,
        };
        let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let peer =
            std::net::SocketAddrV4::new(Ipv4Addr::LOCALHOST, listener.local_addr().unwrap().port());
        let greeting = TcpGreeting {
            send_abci: true,
            broadcast_group: BroadcastGroup::Default,
            id: TcpId::Live,
        };
        let linked = state.l1_hash;
        let sender = std::thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let actual: TcpGreeting =
                read_bincode_frame(&mut socket, 1000, 1000, Some(1000)).unwrap();
            assert_eq!(actual, greeting);
            let reply = AbciStreamGreeting::Kind0 {
                blob: state.serialized_state,
                height: state.height,
                hash: state.hash,
            };
            write_bincode_frame(&mut socket, reply, 4001).unwrap();
            write_bincode_frame(&mut socket, row(), 4001).unwrap();
            write_bincode_frame(&mut socket, EvmKvsMsg::Done, 4001).unwrap();
        });
        let (reply, stream) = exchange(
            CatchUpRequest {
                peer,
                greeting,
                timeout: Duration::from_secs(5),
                reply_limit: EvmCheckpointHome::STATE_GREETING_LIMIT,
            },
            &callbacks::Listeners::default(),
        )
        .unwrap();
        let state = EvmCheckpointHome::admit_state_reply(reply, |vote, evidence| {
            vote.height == 14
                && vote.l1_hash == linked
                && matches!(evidence, StateQuorum::Left([]) | StateQuorum::Right([]))
        })
        .unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        let Published { receipt, .. } = restore(
            &out,
            Chain::Testnet,
            state,
            None,
            DEFAULT_EVM_BYTES,
            |limit| {
                assert_eq!(limit, 4_000_000);
                stream.page(limit, deadline)
            },
        )
        .unwrap();
        sender.join().unwrap();
        assert_eq!(receipt["height"], 14);
        assert_eq!(receipt["evm_bytes"], 55);
        let verified = out.join("verified");
        assert!(!out.join(".incoming").exists());
        assert_eq!(fs::read(verified.join("state.rmp")).unwrap(), BLOB);
        assert_eq!(receipt["abci_digest"], format_hex_32(&expected));
        let hashes =
            evm::decode_lt_hashes_sidecar(&fs::read(verified.join("lt_hashes.json")).unwrap())
                .unwrap();
        assert_eq!(hashes.accounts_hash.n_elements, 1);
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(
                &fs::read(verified.join("receipt.json")).unwrap()
            )
            .unwrap(),
            receipt
        );
        assert!(
            restore(
                &out,
                Chain::Testnet,
                admitted(),
                None,
                DEFAULT_EVM_BYTES,
                |_| panic!()
            )
            .is_err()
        );
        assert_eq!(fs::read(verified.join("state.rmp")).unwrap(), BLOB);
        // Re-read the published wire evidence. The test-only callback
        // checks both lists and the original vote independent of receipt.json.
        let check = || {
            EvmCheckpointHome::admit_state_reply(
                receipt::greeting(&verified, DEFAULT_STATE_BYTES).unwrap(),
                |vote, evidence| {
                    vote.height == 14
                        && vote.l1_hash == linked
                        && matches!(evidence, StateQuorum::Left([]) | StateQuorum::Right([]))
                },
            )
        };
        let replay = check().unwrap();
        assert_eq!(replay.abci_digest, expected);
        assert_eq!(replay.serialized_state.0, BLOB);
        let proof_path = verified.join("greeting_hash.bin");
        let mut proof = fs::read(&proof_path).unwrap();
        *proof.last_mut().unwrap() ^= 1;
        fs::write(&proof_path, proof).unwrap();
        assert!(matches!(check(), Err(NodeError::L1HashMismatch { .. })));
        println!("post-admission synthetic {receipt}");
        fs::remove_dir_all(out).unwrap();
    }

    #[test]
    fn bad_height_chain_missing_page_and_mismatched_root_publish_nothing() {
        let out = std::env::temp_dir().join(format!("hl-startup-rollback-{}", std::process::id()));
        let mut state = admitted();
        state.height += 1;
        assert!(matches!(
            restore(
                &out,
                Chain::Testnet,
                state,
                None,
                DEFAULT_EVM_BYTES,
                |_| panic!()
            ),
            Err(NodeError::L1HashHeightMismatch { .. })
        ));
        assert!(matches!(
            restore(
                &out,
                Chain::Mainnet,
                admitted(),
                None,
                DEFAULT_EVM_BYTES,
                |_| panic!()
            ),
            Err(NodeError::Chain)
        ));
        assert!(!out.exists());
        let mut first = Some(row());
        assert!(matches!(
            restore(
                &out,
                Chain::Testnet,
                admitted(),
                None,
                DEFAULT_EVM_BYTES,
                |_| first.take().ok_or("EOF".into())
            ),
            Err(NodeError::EvmKvsRead(_))
        ));
        assert!(!out.exists());
        assert!(matches!(
            restore(
                &out,
                Chain::Testnet,
                admitted(),
                None,
                DEFAULT_EVM_BYTES,
                |_| Ok(EvmKvsMsg::Done)
            ),
            Err(NodeError::AbciDigestMismatch { .. })
        ));
        assert!(!out.exists());
    }

    #[test]
    fn retry_admits_each_root_again_and_never_splices_two_checkpoints() {
        use net_utils::tcp::write_bincode_frame;
        use std::{cell::Cell, collections::BTreeSet, net::TcpListener};

        // Test-only vote decisions. Exercise the actual greeting, EVM
        // reader, staging and paired-root check on fresh loopback sockets.
        let out = std::env::temp_dir().join(format!("hl-startup-retry-{}", std::process::id()));
        let config = |n| {
            let roots = (1..=n).map(|i| Ipv4Addr::new(127, 0, 0, i)).collect();
            let mut config = GossipConfigInner::default_for_chain(Chain::Testnet, roots).unwrap();
            config.try_new_peers = false;
            config
        };
        let mut seen = BTreeSet::new();
        let mut waits = Vec::new();
        let votes = Cell::new(0);
        let expected = admitted().l1_hash;
        let request = |mut req: CatchUpRequest, pages: Vec<EvmKvsMsg>| {
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
            req.peer = std::net::SocketAddrV4::new(
                Ipv4Addr::LOCALHOST,
                listener.local_addr().unwrap().port(),
            );
            let sender = std::thread::spawn(move || {
                let (mut socket, _) = listener.accept().unwrap();
                socket
                    .set_read_timeout(Some(Duration::from_secs(5)))
                    .unwrap();
                let greeting = read_bincode_frame(&mut socket, 1000, 1000, Some(1000)).unwrap();
                assert_eq!(req.greeting, greeting);
                let state = admitted();
                let reply = AbciStreamGreeting::Kind0 {
                    blob: state.serialized_state,
                    height: state.height,
                    hash: state.hash,
                };
                write_bincode_frame(&mut socket, reply, 4001).unwrap();
                for page in pages {
                    write_bincode_frame(&mut socket, page, 4001).unwrap();
                }
            });
            let reply = exchange(req, &callbacks::Listeners::default());
            sender.join().unwrap();
            reply
        };
        let check = |vote: &node_runtime::StateVote, evidence: StateQuorum<'_>| {
            votes.set(votes.get() + 1);
            vote.height == 14
                && vote.l1_hash == expected
                && matches!(evidence, StateQuorum::Left([]) | StateQuorum::Right([]))
        };
        let Published { receipt, .. } = restore_from_roots(
            config(5),
            &out,
            None,
            DEFAULT_EVM_BYTES,
            |_| panic!("unexpected referral lookup"),
            |req| {
                assert!(!out.exists());
                assert!(seen.insert(req.peer));
                let pages = match seen.len() {
                    1 => vec![row()], // EOF after one valid row
                    2 => vec![EvmKvsMsg::Batch(vec![])],
                    3 => vec![EvmKvsMsg::Done], // cannot inherit the first row
                    4 => vec![row(), EvmKvsMsg::Done],
                    _ => panic!("retried after publication"),
                };
                request(req, pages)
            },
            check,
            |delay| waits.push(delay),
        )
        .unwrap();
        assert_eq!(receipt["evm_bytes"], 55);
        assert_eq!(seen.len(), 4);
        assert_eq!(votes.get(), 8);
        assert_eq!(waits, [Duration::from_secs(5); 3]);
        assert!(out.join("verified/state.rmp").is_file());
        fs::remove_dir_all(&out).unwrap();

        let mut waits = 0;
        let err = restore_from_roots(
            config(2),
            &out,
            None,
            DEFAULT_EVM_BYTES,
            |_| panic!("unexpected referral lookup"),
            |req| request(req, vec![EvmKvsMsg::Done]),
            check,
            |_| waits += 1,
        )
        .unwrap_err();
        assert!(matches!(err, NodeError::AbciDigestMismatch { .. }));
        assert_eq!(waits, 1);
        assert!(!out.exists());
        let err = restore_from_roots(
            config(2),
            &out.join("missing-parent"),
            None,
            DEFAULT_EVM_BYTES,
            |_| panic!("unexpected referral lookup"),
            |req| request(req, vec![]),
            check,
            |_| panic!("retried a local error"),
        )
        .unwrap_err();
        assert!(matches!(err, NodeError::Gossip(_)));
        assert!(!out.exists());
        let err = restore_from_roots(
            config(2),
            &out,
            None,
            DEFAULT_EVM_BYTES,
            |_| panic!("unexpected referral lookup"),
            |_| Err(NodeError::Config("bind".into())),
            check,
            |_| panic!("retried a local bind error"),
        )
        .unwrap_err();
        assert!(matches!(err, NodeError::Config(_)));
        let err = restore_from_roots(
            config(2),
            &out,
            None,
            DEFAULT_EVM_BYTES,
            |_| panic!("unexpected referral lookup"),
            |req| {
                let reply = request(req, vec![row(), EvmKvsMsg::Done])?;
                fs::create_dir(&out).unwrap();
                fs::write(out.join("other"), b"untouched").unwrap();
                Ok(reply)
            },
            check,
            |_| panic!("retried over another writer"),
        )
        .unwrap_err();
        assert!(matches!(err, NodeError::Gossip(_)));
        assert_eq!(fs::read(out.join("other")).unwrap(), b"untouched");
        fs::remove_dir_all(&out).unwrap();

        // A failed page transfer on the final root can supply a fresh
        // candidate. No partial rows, vote results or sockets survive.
        let mut one = config(1);
        one.try_new_peers = true;
        let root = Ipv4Addr::LOCALHOST;
        let next = Ipv4Addr::new(127, 0, 0, 72);
        let mut queried = Vec::new();
        let mut selected = Vec::new();
        votes.set(0);
        let mut waits = Vec::new();
        let saved = restore_from_roots(
            one,
            &out,
            None,
            DEFAULT_EVM_BYTES,
            |ip| {
                assert!(!out.exists());
                queried.push(ip);
                Ok(vec![net_utils::PeerEntry {
                    ip: next,
                    is_validator: true,
                    value: 0,
                }])
            },
            |req| {
                let ip = *req.peer.ip();
                selected.push(ip);
                let mut pages = vec![row()];
                if ip == next {
                    pages.push(EvmKvsMsg::Done);
                }
                request(req, pages)
            },
            check,
            |delay| waits.push(delay),
        )
        .unwrap();
        assert_eq!(queried, [root]);
        assert_eq!(selected, [root, next]);
        assert_eq!(waits, [Duration::from_secs(5)]);
        assert_eq!(votes.get(), 4);
        assert_eq!(saved.receipt["evm_bytes"], 55);
        fs::remove_dir_all(out).unwrap();
    }

    #[test]
    fn resume_reads_the_exact_completed_shard_and_rejects_changed_or_skipped_rows() {
        use node115_db::rocks_db::RocksDbShard::EvmState;
        use std::{collections::BTreeMap, os::unix::fs::symlink, path::PathBuf, time::SystemTime};

        fn capture(dir: &Path, tree: &mut BTreeMap<PathBuf, (SystemTime, Vec<u8>)>) {
            for entry in fs::read_dir(dir).unwrap() {
                let entry = entry.unwrap();
                let meta = entry.metadata().unwrap();
                let bytes = if meta.is_dir() {
                    capture(&entry.path(), tree);
                    vec![]
                } else {
                    fs::read(entry.path()).unwrap()
                };
                tree.insert(entry.path(), (meta.modified().unwrap(), bytes));
            }
        }

        let out = std::env::temp_dir().join(format!("hl-receipt-disk-{}", std::process::id()));
        let mut msgs = [row(), EvmKvsMsg::Done].into_iter();
        restore(
            &out,
            Chain::Testnet,
            admitted(),
            None,
            DEFAULT_EVM_BYTES,
            |_| Ok(msgs.next().unwrap()),
        )
        .unwrap();
        let dir = out.join("verified");
        let height_dir = DbHome::new(&dir).unwrap().checkpoint_dir_for_height(14);
        let shard = height_dir.join(EvmState.dir_name());
        let marker = EvmState.checkpoint_complete_marker_path(&height_dir);
        let expected = evm::read_lt_hashes_sidecar(&dir).unwrap();
        let check = || receipt::check_database(&dir, 14, &expected);
        let mut before = BTreeMap::new();
        capture(&dir, &mut before);
        check().unwrap();
        check().unwrap();
        assert!(receipt::check_database(&dir, 15, &expected).is_err());
        let mut after = BTreeMap::new();
        capture(&dir, &mut after);
        assert!(
            before == after,
            "receipt changed during read-only verification"
        );

        let moved = out.join("moved");
        for path in [marker, shard.join("CURRENT"), shard.clone()] {
            fs::rename(&path, &moved).unwrap();
            assert!(check().is_err());
            assert!(!path.exists());
            symlink(&moved, &path).unwrap();
            assert!(check().is_err());
            fs::remove_file(&path).unwrap();
            fs::rename(&moved, &path).unwrap();
        }
        symlink(shard.join("CURRENT"), shard.join("extra")).unwrap();
        assert!(check().is_err());
        fs::remove_file(shard.join("extra")).unwrap();
        check().unwrap();

        let mut db = NativeShardKvStore::open(&height_dir, EvmState).unwrap();
        db.put_page([
            (
                [b"Ea".as_slice(), &[9; 20]].concat(),
                vec![0x81, 0xa1, b'n', 1],
            ),
            ([b"Ec".as_slice(), &[7; 32]].concat(), vec![0xc4, 1, 0x60]),
            (
                [b"Es".as_slice(), &[5; 52]].concat(),
                [&[0xc4, 32][..], &[6; 32]].concat(),
            ),
        ])
        .unwrap();
        db.compact_all();
        let changed = evm::rebuild_evm_lt_hashes_from_kv(&db).unwrap();
        drop(db);
        assert_ne!(expected.accounts_hash, changed.accounts_hash);
        assert_eq!(changed.storage_hash.n_elements, 1);
        assert_eq!(changed.contracts_hash.n_elements, 1);
        assert_eq!(persisted_hashes(&dir, 14).unwrap(), changed);
        fs::write(
            dir.join("lt_hashes.json"),
            evm::encode_lt_hashes_sidecar(&changed).unwrap(),
        )
        .unwrap();
        assert!(check().unwrap_err().to_string().contains("disagree"));

        let mut db = NativeShardKvStore::open(&height_dir, EvmState).unwrap();
        db.put_page([(b"Ex".to_vec(), vec![0x80])]).unwrap();
        db.compact_all();
        assert_eq!(evm::rebuild_evm_lt_hashes_from_kv(&db).unwrap(), changed);
        drop(db);
        let err = receipt::check_database(&dir, 14, &changed).unwrap_err();
        assert!(
            err.to_string().contains("unsupported EVM checkpoint row"),
            "{err}"
        );
        fs::remove_dir_all(out).unwrap();
    }

    fn contract_page(i: u8) -> EvmKvsMsg {
        // Synthetic Ec value just below the sender's page ceiling.
        let mut key = [b"Ec".as_slice(), &[0; 32]].concat();
        key[33] = i;
        let mut raw = vec![0xc6];
        raw.extend_from_slice(&1_990_000u32.to_be_bytes());
        raw.resize(1_990_005, 0);
        EvmKvsMsg::Batch(vec![(ByteVec(key), ByteVec(raw))])
    }

    #[test]
    fn streamed_pages_can_cross_256_mib_without_holding_the_snapshot() {
        let mut budget = PageBudget::new(MAX_EVM_BYTES);
        for i in 0..135 {
            budget.check(&contract_page(i)).unwrap();
        }
        assert_eq!(budget.bytes, 135 * (32 + 34 + 1_990_005));
        println!("135 ordered pages, {} charged bytes", budget.bytes);
    }

    #[test]
    #[ignore = "writes and compacts over 256 MiB of synthetic RocksDB input"]
    fn large_evm_snapshot_publishes_and_reopens_across_the_default_budget() {
        let out = std::env::temp_dir().join(format!("hl-large-evm-{}", std::process::id()));
        // Construct the expected preimages directly: suffix || original code.
        let mut expected = LtHashes::default();
        let mut preimage = vec![0; 32 + 1_990_000];
        for i in 0..135 {
            preimage[31] = i;
            expected.contracts_hash.mix_in(&preimage);
        }
        let state = admitted_with_evm(BLOB, 14, &expected);
        let mut pages = (0..135).map(contract_page).chain([EvmKvsMsg::Done]);
        let published = restore(&out, Chain::Testnet, state, None, 268_659_585, |limit| {
            assert_eq!(limit, 4_000_000);
            Ok(pages.next().unwrap())
        })
        .unwrap();
        assert_eq!(published.receipt["evm_bytes"], 268_659_585);
        receipt::check_database(&out.join("verified"), 14, &expected).unwrap();
        println!("reopened 135 contract rows: {}", published.receipt);
        fs::remove_dir_all(out).unwrap();
    }

    #[test]
    fn page_budget_rejects_skipped_rows_repeat_keys_and_overflow_before_write() {
        let mut budget = PageBudget::new(DEFAULT_EVM_BYTES);
        budget.check(&row()).unwrap();
        assert!(budget.check(&row()).is_err());
        let mut budget = PageBudget::new(DEFAULT_EVM_BYTES);
        let bad = EvmKvsMsg::Batch(vec![(ByteVec(b"Ea".to_vec()), ByteVec(vec![0x80]))]);
        assert!(budget.check(&bad).is_err());
        for (requested, ceiling) in [(DEFAULT_EVM_BYTES, 268_435_456), (u64::MAX, 99_999_999_999)] {
            let mut budget = PageBudget::new(requested);
            budget.bytes = ceiling - 55;
            budget.check(&row()).unwrap();
            assert_eq!(budget.bytes, ceiling);
            let mut over = PageBudget::new(requested);
            over.bytes = ceiling - 54;
            assert!(over.check(&row()).unwrap_err().contains("budget"));
            assert_eq!(over.bytes, ceiling + 1);
        }
        let mut over = PageBudget::new(MAX_EVM_BYTES);
        over.bytes = u64::MAX - 1;
        assert!(over.check(&row()).unwrap_err().contains("budget"));
        assert_eq!(over.bytes, u64::MAX);
    }
}
