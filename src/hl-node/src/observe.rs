//! INFERRED #115 RE-012-peer-ingress, entire module. No byte identity claim.
//! The connector and wire readers come from #115. Explicit opt-in, root
//! restrictions, observation budget and JSON output are local integration policy.
//! An accepted greeting authenticates neither the chain nor its validator set.

mod bootstrap;
mod callbacks;
mod discovery;
mod sync;

use bincode_fork::{decode_from_slice, standard};
use bootstrap::release::{self, Release};
use hl_node::cli::{ParsedCommand, Subcommand};
use hl_node::loopback_sync::ingress::{CheckpointSync, NamedVerifier};
use net_utils::{
    FramedTcpStream, GossipRpcRequest, GossipRpcResponse, GossipStatus, tcp::read_frame,
};
use node_runtime::{
    Chain, NodeError,
    gossip_config::{GossipConfigInner, GossipConfigReloader, GossipStartup},
    gossip_rpc::wire::{ReplayPayload, replay_parent_projection},
    node_port::NodePort,
    peer_sync::{CandidateFailure, NvReceiver, NvStreamCandidates, NvWireMessage},
};
use serde_json::json;
use std::{
    hash::{BuildHasher, Hasher, RandomState},
    io::{self, Read, Write},
    net::{Ipv4Addr, SocketAddrV4, TcpStream},
    num::NonZeroU64,
    path::Path,
    process::ExitCode,
    thread,
    time::{Duration, Instant},
};
use sync::Source;

// #115 0x5a80918 and 0x5a8095e. One deadline covers header and body,
// including short reads on the same socket.
const MESSAGE_LIMIT: u64 = 10_000_000;
const MESSAGE_TIMEOUT: Duration = Duration::from_secs(20);

struct Timed<'a>(&'a TcpStream, Instant);

impl Timed<'_> {
    fn remaining(&self) -> io::Result<Duration> {
        self.1
            .checked_duration_since(Instant::now())
            .filter(|t| !t.is_zero())
            .ok_or_else(|| io::ErrorKind::TimedOut.into())
    }
}

impl Read for Timed<'_> {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        self.0.set_read_timeout(Some(self.remaining()?))?;
        self.0.read(bytes)
    }
}

// INFERRED #115 RE-012-peer-ingress. A short write does not renew the timer.
impl Write for Timed<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.set_write_timeout(Some(self.remaining()?))?;
        self.0.write(bytes)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}

fn gossip_error(error: impl ToString) -> NodeError {
    NodeError::Gossip(error.to_string())
}

enum Mode {
    Bootstrap,
    Status,
    Watch,
    Latest,
    Stream(Option<NonZeroU64>),
}

pub fn run(cmd: &ParsedCommand) -> ExitCode {
    let sync = cmd.values.contains_key("sync-gossip");
    let verify = cmd.values.get("verify-gossip");
    let output = cmd.values.get("bootstrap-gossip");
    let option = if output.is_some() {
        "bootstrap-gossip"
    } else if verify.is_some() {
        "verify-gossip"
    } else if sync {
        "sync-gossip"
    } else {
        "observe-gossip"
    };
    if cmd.subcommand != Subcommand::RunNonValidator
        || cmd.key.is_some()
        || cmd.flags.iter().any(|flag| {
            !matches!(flag.as_str(), "dry-run" | "discover-gossip")
                && !(flag == "verify-first-batch" && output.is_some())
        })
        || cmd.values.keys().any(|key| {
            key != option
                && key != "gossip-bind"
                && !(key == "gossip-release" && !sync)
                && !(matches!(key.as_str(), "gossip-state-bytes" | "verify-batches")
                    && (output.is_some() || verify.is_some()))
                && !(output.is_some() && key == "bootstrap-evm-bytes")
                && !(option == "sync-gossip" && key == "data-dir")
                && !(option == "verify-gossip"
                    && matches!(key.as_str(), "tip-digest" | "checkpoint-root" | "replay-root"))
        })
    {
        eprintln!(
            "--{option} requires run-non-validator without keys, other modes or unrelated options"
        );
        return ExitCode::from(2);
    }
    let dir = cmd.values.get("data-dir").filter(|v| !v.is_empty());
    if sync && dir.is_none() {
        eprintln!("--sync-gossip requires --data-dir with a trusted checkpoint");
        return ExitCode::from(2);
    }
    // INFERRED #115 RE-012-peer-ingress. A fixed named checkpoint has
    // no execution worker, so only finite verification requests are allowed.
    let batches = match cmd.values.get("verify-batches") {
        Some(_) if cmd.flags.contains("verify-first-batch") => {
            eprintln!("choose either --verify-batches or --verify-first-batch");
            return ExitCode::from(2);
        }
        Some(value) => match value.parse::<NonZeroU64>() {
            Ok(n) => Some(n),
            Err(_) => {
                eprintln!("--verify-batches expects a positive batch count");
                return ExitCode::from(2);
            }
        },
        None => cmd
            .flags
            .contains("verify-first-batch")
            .then_some(NonZeroU64::MIN),
    };
    let mode = match cmd.values[option].as_str() {
        _ if output.is_some() => Mode::Bootstrap,
        _ if verify.is_some() => Mode::Stream(Some(batches.unwrap_or(NonZeroU64::MIN))),
        "status" if !sync => Mode::Status,
        "watch" if !sync => Mode::Watch,
        "latest" if !sync => Mode::Latest,
        "follow" => Mode::Stream(None),
        s => match s.parse() {
            Ok(n) => Mode::Stream(Some(n)),
            Err(_) if sync => {
                eprintln!("--sync-gossip expects a positive batch count or follow");
                return ExitCode::from(2);
            }
            Err(_) => {
                eprintln!(
                    "--observe-gossip expects status, watch, latest, a positive frame count or follow"
                );
                return ExitCode::from(2);
            }
        },
    };
    let chain = cmd.chain.into();
    let bind = match cmd.values.get("gossip-bind") {
        Some(text) => match text.parse::<Ipv4Addr>() {
            Ok(ip)
                if matches!(mode, Mode::Stream(_) | Mode::Bootstrap)
                    && !ip.is_multicast()
                    && !ip.is_broadcast()
                    && (chain != Chain::Local || ip.is_loopback()) =>
            {
                Some(ip)
            }
            _ => {
                eprintln!(
                    "--gossip-bind requires a local IPv4 address and a stream mode (loopback only for Local)"
                );
                return ExitCode::from(2);
            }
        },
        None => None,
    };
    // #115 0x5645b5b..0x5645b65 supplies the two built-in Testnet roots.
    // Startup checks the override's chain, unlike subsequent file reloads.
    let (mut config, tracker) = match GossipStartup::resolve(Path::new("."), chain, None) {
        Ok(GossipStartup::Override(file)) => (file.current().clone(), Some(file)),
        Ok(GossipStartup::Fixed(config)) if chain == Chain::Testnet => (config, None),
        Ok(GossipStartup::Fixed(_)) => {
            eprintln!("--{option} requires explicit roots in override_gossip_config.json");
            return ExitCode::from(4);
        }
        Err(error) => {
            eprintln!("gossip configuration failed: {error}");
            return ExitCode::from(4);
        }
    };
    if let Err(error) = check_roots(&config, chain, chain == Chain::Local) {
        eprintln!("{error}");
        return ExitCode::from(4);
    }
    // A peer reply never enables discovery or changes the root set.
    let discover = cmd.flags.contains("discover-gossip");
    // A loopback checkpoint can omit the signed release required for
    // public use. A Peers response must not promote it to public sync.
    if discover && (sync || verify.is_some()) && config.root_ips().all(|ip| ip.is_loopback()) {
        eprintln!("--discover-gossip requires a public root for checkpoint streams");
        return ExitCode::from(2);
    }
    if discover
        && (!matches!(mode, Mode::Stream(_) | Mode::Bootstrap)
            || !matches!(chain, Chain::Local | Chain::Mainnet | Chain::Testnet)
            || !config.try_new_peers)
    {
        eprintln!("--discover-gossip requires a stream or bootstrap with try_new_peers enabled");
        return ExitCode::from(2);
    }
    config.try_new_peers = discover;
    let discovery = if discover { "one-hop" } else { "off" };
    let dry = cmd.flags.contains("dry-run");
    let selection = cmd.values.get("gossip-release").map(String::as_str);
    // INFERRED #115 RE-012-peer-ingress. The in-memory allowance belongs
    // to this invocation, independent of peer data and saved receipts.
    let state_limit = match cmd.values.get("gossip-state-bytes") {
        None => bootstrap::DEFAULT_STATE_BYTES,
        Some(value) => match value.parse::<u64>() {
            Ok(n @ 1..=bootstrap::MAX_STATE_BYTES) => n,
            _ => {
                eprintln!(
                    "--gossip-state-bytes expects 1 through {}",
                    bootstrap::MAX_STATE_BYTES
                );
                return ExitCode::from(2);
            }
        },
    };
    if let Some(output) = output {
        // INFERRED #115 RE-012-peer-ingress. Only the operator can
        // raise the local disk budget, never a peer or a saved receipt.
        let evm_limit = match cmd.values.get("bootstrap-evm-bytes") {
            None => bootstrap::DEFAULT_EVM_BYTES,
            Some(value) => match value.parse::<u64>() {
                Ok(n @ 1..=bootstrap::MAX_EVM_BYTES) => n,
                _ => {
                    eprintln!(
                        "--bootstrap-evm-bytes expects 1 through {}",
                        bootstrap::MAX_EVM_BYTES
                    );
                    return ExitCode::from(2);
                }
            },
        };
        return match bootstrap::run(
            config,
            bind,
            Path::new(output),
            dry,
            selection,
            batches.map(|count| (cmd.chain, count)),
            bootstrap::Limits {
                state: state_limit,
                evm: evm_limit,
            },
        ) {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("gossip bootstrap failed: {error}");
                ExitCode::from(4)
            }
        };
    }
    let remote = !dry && config.root_ips().any(|ip| !ip.is_loopback());
    let mut release = None;
    if let Some(choice) = selection.filter(|_| verify.is_none()) {
        if !matches!(mode, Mode::Status | Mode::Watch) {
            eprintln!(
                "--gossip-release requires status, watch, bootstrap or read-only verification"
            );
            return ExitCode::from(2);
        }
        match Release::load(chain, choice, remote) {
            Ok(record) => {
                eprintln!(
                    "signed release index={} hardfork={}",
                    record.index(),
                    record.version()
                );
                release = Some(record);
            }
            Err(error) => {
                eprintln!("release verification failed: {error}");
                return ExitCode::from(4);
            }
        }
    }
    let checkpoint = if let Some(file) = verify {
        let Ok(index) = selection.map(release::index).transpose() else {
            eprintln!("--verify-gossip requires a positive numeric --gossip-release if specified");
            return ExitCode::from(2);
        };
        let index = index.unwrap_or(115);
        let parse = |key: &str| {
            cmd.values
                .get(key)
                .map(|text| {
                    hl_node::engine::parse_hex_32(text).ok_or_else(|| {
                        eprintln!("--{key} expects a 32-byte hexadecimal digest");
                    })
                })
                .transpose()
        };
        let (Ok(digest), Ok(root), Ok(replay)) =
            (parse("tip-digest"), parse("checkpoint-root"), parse("replay-root"))
        else {
            return ExitCode::from(2);
        };
        let path = Path::new(file);
        let verifier = if path.is_dir() {
            bootstrap::resume(cmd.chain, path, digest, root, remote, index, state_limit, replay)
        } else if cmd.values.contains_key("gossip-state-bytes") {
            eprintln!(
                "--gossip-state-bytes requires a saved startup directory for --verify-gossip"
            );
            return ExitCode::from(2);
        } else {
            NamedVerifier::open_with_replay(cmd.chain, path, digest, root, index, replay)
        };
        let verifier = verifier.and_then(|state| {
            let plan = state.status_plan(&config)?;
            if !dry {
                check_status(plan, bind, false)?;
            }
            Ok(state)
        });
        match verifier {
            Ok(state) => {
                let (round, pair) = state.tip();
                if replay.is_some() {
                    eprintln!("in-memory execution limited to state_start actions; final root comparison requires the requested batches");
                }
                eprintln!(
                    "native checkpoint verification: requested_chain={} checkpoint_round={round} hardfork={pair:?} read_only=true dry_run={dry} discovery={discovery} checkpoint_root_checked={} signed_snapshot={} parent_from_qc={} release_index={index}",
                    chain.as_str(),
                    state.matched_root().is_some(),
                    state.signed_snapshot(),
                    state.uses_parent_certificate()
                );
                Some(Source::Native(Box::new(state)))
            }
            Err(error) => {
                eprintln!("native checkpoint admission failed: {error}");
                return ExitCode::from(4);
            }
        }
    } else if let Some(dir) = dir {
        match CheckpointSync::open(cmd.chain, Path::new(dir), &config, dry, |plan| {
            check_status(plan, bind, matches!(mode, Mode::Stream(None)))
        }) {
            Ok(state) => {
                eprintln!(
                    "checkpoint sync: requested_chain={} roots={} discovery={discovery} dry_run={dry}",
                    chain.as_str(),
                    config.root_ips().len()
                );
                state.map(|s| Source::Engine(Box::new(s)))
            }
            Err(err) => {
                eprintln!("checkpoint admission failed: {err}");
                return ExitCode::from(4);
            }
        }
    } else {
        eprintln!(
            "read-only gossip: requested_chain={} roots={} discovery={discovery} verified=false",
            chain.as_str(),
            config.root_ips().len()
        );
        None
    };
    if dry {
        return ExitCode::SUCCESS;
    }
    let listeners = match callbacks::Listeners::open(bind) {
        Ok(listeners) => listeners,
        Err(error) => {
            eprintln!("gossip bind: {error}");
            return ExitCode::from(4);
        }
    };
    match observe(
        &config,
        tracker,
        mode,
        &listeners,
        discovery::Search::default(),
        checkpoint,
        release.as_ref(),
        &mut io::stdout().lock(),
    ) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!(
                "gossip {} failed: {error}",
                if sync {
                    "sync"
                } else if verify.is_some() {
                    "verification"
                } else {
                    "observation"
                }
            );
            ExitCode::from(4)
        }
    }
}

// One budget for connect and the complete framed exchange (0x5a6a640).
fn rpc(
    ip: Ipv4Addr,
    bind: Option<Ipv4Addr>,
    request: GossipRpcRequest,
) -> Result<GossipRpcResponse, NodeError> {
    let addr = SocketAddrV4::new(ip, NodePort::GossipRpc.port());
    let timeout = node_runtime::STATUS_QUERY_TIMEOUT;
    let deadline = Instant::now() + timeout;
    let limit = request.response_limit();
    // INFERRED #115 RE-012-peer-ingress. Peers (0x2adacc4) and local
    // Status (0x2adee64) both call 0x2ae0100. Use the same exchange for
    // the read-only observer. Block queries have a separate transport.
    let socket = match request {
        GossipRpcRequest::Peers | GossipRpcRequest::Status => {
            discovery::connect(addr, bind, deadline, &request)
        }
        GossipRpcRequest::ClientBlocks { .. } => dial(addr, bind, timeout),
    }
    .map_err(gossip_error)?;
    let mut stream = FramedTcpStream::new(socket, limit, limit).map_err(gossip_error)?;
    stream
        .exchange_until(request, limit, deadline)
        .map_err(gossip_error)
}

fn status(ip: Ipv4Addr) -> Result<GossipStatus, NodeError> {
    match rpc(ip, None, GossipRpcRequest::Status)? {
        GossipRpcResponse::GossipStatus(Some(value)) => Ok(value),
        GossipRpcResponse::GossipStatus(None) => Err(gossip_error("peer has no status")),
        _ => Err(gossip_error("expected GossipStatus")),
    }
}

// #115 0x2adce40. Status can make a local checkpoint ineligible. It
// cannot authenticate one, change its version or supply its parent.
fn check_status(
    plan: node_runtime::LocalStatusPlan,
    bind: Option<Ipv4Addr>,
    follow: bool,
) -> io::Result<()> {
    use node_runtime::LocalStateDecision;
    let mut retried = false;
    let decision = plan
        .resolve(
            |ip, _| match rpc(ip, bind, GossipRpcRequest::Status)? {
                GossipRpcResponse::GossipStatus(s) => Ok(s),
                _ => Err(gossip_error("expected GossipStatus")),
            },
            |delay| {
                // The bounded CLI allows one fresh round. Follow retains the
                // native retry loop. Each round starts with an empty IP map.
                if !follow && retried {
                    return Err(gossip_error(
                        LocalStateDecision::InsufficientRpcStatuses.diagnostic_msg(),
                    ));
                }
                retried = true;
                thread::sleep(delay);
                Ok(())
            },
        )
        .map_err(io::Error::other)?;
    if decision != LocalStateDecision::UseLocal {
        return Err(io::Error::other(decision.diagnostic_msg()));
    }
    eprintln!("checkpoint freshness: {}", decision.diagnostic_msg());
    Ok(())
}

// Connect the stream and its bootstrap queries from the same address.
fn dial(addr: SocketAddrV4, bind: Option<Ipv4Addr>, left: Duration) -> io::Result<TcpStream> {
    let Some(local) = bind else {
        return TcpStream::connect_timeout(&addr.into(), left);
    };
    use socket2::{Domain, Socket, Type};
    let stream = Socket::new(Domain::IPV4, Type::STREAM, None)?;
    stream.bind(&SocketAddrV4::new(local, 0).into())?;
    stream.connect_timeout(&addr.into(), left)?;
    Ok(stream.into())
}

// Observe the same live greeting selected by the NV worker. Keep the read
// handle only if the connector consumed a Kind3 reply on that exact socket.
fn connect(
    ip: Ipv4Addr,
    greeting: net_utils::gossip::TcpGreeting,
    listeners: &callbacks::Listeners,
) -> Result<TcpStream, NodeError> {
    listeners.select(ip);
    let bind = listeners.local();
    let addr = SocketAddrV4::new(ip, NodePort::Gossip.port());
    // INFERRED #115 RE-012-peer-ingress. A clone would keep a failed
    // connection alive across the drop at 0x5a66fb1 and the retry wait.
    let stream = NvStreamCandidates::connect_live(greeting, |left| {
        let socket = dial(addr, bind, left).map_err(gossip_error)?;
        eprintln!("{ip} TCP connected, awaiting live greeting");
        FramedTcpStream::new(socket, MESSAGE_LIMIT, MESSAGE_LIMIT).map_err(gossip_error)
    })?;
    Ok(stream.into_inner())
}

// 0x5a806f0. Use the same absolute deadline, size limits and typed reader as
// the loopback follower. Report any suffix accepted by the prefix decoder.
struct Message {
    payload: ReplayPayload,
    wire_body_bytes: u32,
    lz4: bool,
    decoded_bytes: usize,
    trailing_bytes: usize,
}

fn message(socket: &TcpStream) -> Result<Message, NodeError> {
    let mut timed = Timed(socket, Instant::now() + MESSAGE_TIMEOUT);
    let (bytes, header) =
        read_frame(&mut timed, MESSAGE_LIMIT, MESSAGE_LIMIT).map_err(gossip_error)?;
    let (message, consumed) =
        decode_from_slice::<NvWireMessage>(&bytes, standard().with_limit_bytes(MESSAGE_LIMIT))
            .map_err(gossip_error)?;
    Ok(Message {
        payload: message.0,
        wire_body_bytes: header.payload_len,
        lz4: header.flag == 1,
        decoded_bytes: bytes.len(),
        trailing_bytes: bytes.len() - consumed,
    })
}

fn summary(message: Message) -> serde_json::Value {
    let mut row = match &message.payload {
        ReplayPayload::Tx(tx) => json!({"kind":"tx","tx_bytes":tx.len()}),
        ReplayPayload::Block { block, attachments } => {
            let parent = replay_parent_projection(&block.header.parent);
            json!({"kind":"block","round":parent.successor,"hardfork":parent.comparison_words,
                   "hashes":block.header.hashes.len(),"attachments":attachments.as_ref().map(Vec::len)})
        }
    };
    row["wire_body_bytes"] = json!(message.wire_body_bytes);
    row["lz4"] = json!(message.lz4);
    row["decoded_bytes"] = json!(message.decoded_bytes);
    row["trailing_bytes"] = json!(message.trailing_bytes);
    row
}

fn status_row(s: GossipStatus) -> serde_json::Value {
    json!({
        "kind": "status",
        "latest_height": s.latest_height,
        "latest_consensus_round": s.latest_consensus_round,
        "hardfork_height": s.hardfork_height,
        "hardfork": [s.hardfork.version, s.hardfork.round]
    })
}

// One inclusive round, never a height interval. A status is an untrusted
// hint from this same peer. Do not retry a peer-only or rate-limit refusal.
fn latest(ip: Ipv4Addr, s: GossipStatus) -> io::Result<serde_json::Value> {
    let round = s
        .latest_consensus_round
        .ok_or_else(|| io::Error::other("no reported round"))?;
    let addr = SocketAddrV4::new(ip, NodePort::GossipRpc.port());
    let clients = node_runtime::gossip_rpc::query_client_blocks(addr, round, round)
        .map_err(io::Error::other)?
        .map_err(io::Error::other)?;
    let [client] = clients.as_slice() else {
        return Err(io::Error::other("expected one ClientBlocks record"));
    };
    let parent = replay_parent_projection(&client.block.header.parent);
    if parent.successor != round
        || parent.comparison_words != [s.hardfork.version, s.hardfork.round]
    {
        return Err(io::Error::other(
            "ClientBlocks disagrees with status round or hardfork",
        ));
    }
    Ok(json!({
        "kind":"client_block", "round":round, "hardfork":parent.comparison_words,
        "hashes":client.block.header.hashes.len(), "attachments":client.attachments.len(),
        "commit_proof":client.block.commit_proof.is_some()
    }))
}

// INFERRED #115 RE-012-peer-ingress. Unlike startup, the file decoder on
// the reload edge accepts empty roots and chain changes. Reject either
// before dialing, and keep a loopback-only checkpoint on loopback.
fn check_roots(config: &GossipConfigInner, chain: Chain, loopback_only: bool) -> io::Result<()> {
    if config.chain != chain {
        return Err(io::Error::other(
            "gossip override changed the requested chain",
        ));
    }
    if config.root_ips().len() == 0 {
        return Err(io::Error::other("no gossip roots"));
    }
    if config.root_ips().any(|ip| {
        ip.is_unspecified()
            || ip.is_multicast()
            || ip.is_broadcast()
            || (loopback_only && !ip.is_loopback())
    }) {
        return Err(io::Error::other(if loopback_only {
            "invalid gossip root: expected loopback IPv4"
        } else {
            "invalid gossip root: expected unicast IPv4"
        }));
    }
    Ok(())
}

fn follow_snapshot(
    initial: &GossipConfigInner,
    replacement: &GossipConfigInner,
    checkpoint: bool,
) -> io::Result<GossipConfigInner> {
    check_roots(
        replacement,
        initial.chain,
        initial.root_ips().all(|ip| ip.is_loopback()),
    )?;
    let mut snapshot = replacement.clone();
    // The startup gate refuses public discovery for a checkpoint stream
    // whose roots are all loopback; a reload to loopback-only roots must
    // not keep discovery the startup check would have refused.
    snapshot.try_new_peers &= initial.try_new_peers
        && !(checkpoint && snapshot.root_ips().all(|ip| ip.is_loopback()));
    Ok(snapshot)
}

fn observe(
    initial: &GossipConfigInner,
    mut tracker: Option<GossipConfigReloader>,
    mode: Mode,
    listeners: &callbacks::Listeners,
    mut discovery: discovery::Search,
    mut checkpoint: Option<Source>,
    release: Option<&Release>,
    out: &mut impl Write,
) -> io::Result<()> {
    let emit = |out: &mut dyn Write, mut row: serde_json::Value, ip: Ipv4Addr| {
        row["peer"] = json!(ip);
        row["requested_chain"] = json!(initial.chain.as_str());
        row["verified"] = json!(false);
        writeln!(out, "{row}")
    };
    let Mode::Stream(limit) = mode else {
        loop {
            let head = initial.root_ips().find_map(|ip| match status(ip) {
                Ok(s) => {
                    if let Some(record) = release {
                        if let Err(e) = record.check(initial.chain, s.hardfork.version) {
                            eprintln!("{ip} signed release mismatch: {e}");
                            return None;
                        }
                    }
                    Some((ip, s))
                }
                Err(error) => {
                    eprintln!("{ip} status: {error}");
                    None
                }
            });
            if let Some((ip, s)) = head {
                let mut row = status_row(s);
                if let Some(record) = release {
                    row["release_index"] = json!(record.index());
                    row["release_hardfork"] = json!(record.version());
                }
                emit(out, row, ip)?;
                if matches!(mode, Mode::Latest) {
                    emit(out, latest(ip, s)?, ip)?;
                }
            }
            if !matches!(mode, Mode::Watch) {
                return head
                    .map(|_| ())
                    .ok_or_else(|| io::Error::other("no root returned a status"));
            }
            // Inferred polling cadence. Watch never asks for ClientBlocks or opens listeners.
            thread::sleep(Duration::from_secs(30));
        }
    };
    // #115 0x5a84ae9 polls on entry to each search. The greeting retry
    // edge at 0x5a86a77 stays inside that search. Preserve the command's
    // opt-in and referral budget across all searches.
    let bind = listeners.local();
    let checkpoint_stream = checkpoint.is_some();
    let mut next_search = |config: &mut GossipConfigInner| -> io::Result<_> {
        if limit.is_none()
            && let Some(file) = tracker.as_mut()
            && file.poll_override_at(node115_base::time::utc_now())
        {
            *config = follow_snapshot(initial, file.current(), checkpoint_stream)?;
        }
        Ok(NvStreamCandidates::new(config))
    };
    let mut config = initial.clone();
    let mut candidates = next_search(&mut config)?;
    let mut budget = config.root_ips().len();
    let mut remaining = limit.map(NonZeroU64::get);
    loop {
        let skip = std::cell::Cell::new(false);
        let result = candidates
            .attempt(
                || RandomState::new().build_hasher().finish(),
                |ip, _, greeting| {
                    let connected = connect(ip, greeting, listeners);
                    skip.set(matches!(
                        connected,
                        Err(NodeError::Config(_) | NodeError::PeerRateLimit)
                    ));
                    connected
                },
                |ip| {
                    if skip.get() {
                        Ok(Vec::new())
                    } else {
                        discovery.for_stream(&config, ip, bind)
                    }
                },
            )
            .ok_or_else(|| io::Error::other("no roots"))?;
        let (ip, socket) = match result {
            Ok(peer) => peer,
            Err(failure) => {
                eprintln!("{} greeting: {}", failure.ip, failure.error);
                if matches!(failure.error, NodeError::Config(_)) {
                    return Err(io::Error::other(failure.error));
                }
                match failure.discovery {
                    Some(Ok(n)) => budget = budget.saturating_add(n),
                    Some(Err(error)) => eprintln!("{} discovery failed: {error}", failure.ip),
                    None => {}
                }
                if remaining.is_some() {
                    budget -= 1;
                    if budget == 0 {
                        return Err(io::Error::other(if config.try_new_peers {
                            "no eligible peer accepted the live greeting"
                        } else {
                            "no root accepted the live greeting"
                        }));
                    }
                }
                thread::sleep(CandidateFailure::RETRY_DELAY);
                continue;
            }
        };
        eprintln!("{ip} live greeting accepted");
        if let Some(state) = &mut checkpoint {
            if sync::receive(state, &socket, ip, bind, config.chain, &mut remaining, out)? {
                return Ok(());
            }
        } else {
            loop {
                match message(&socket) {
                    Ok(row) => emit(out, summary(row), ip)?,
                    Err(error) if remaining.is_some() => return Err(io::Error::other(error)),
                    Err(error) => {
                        eprintln!("{ip} stream closed: {error}");
                        break;
                    }
                }
                if let Some(left) = &mut remaining {
                    *left -= 1;
                    if *left == 0 {
                        return Ok(());
                    }
                }
            }
        }
        drop(socket);
        thread::sleep(NvReceiver::RECONNECT_DELAY);
        candidates = next_search(&mut config)?;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn override_keeps_chain_root_scope_and_command_discovery_limit() {
        let mut initial =
            GossipConfigInner::default_for_chain(Chain::Testnet, vec![Ipv4Addr::LOCALHOST])
                .unwrap();
        let mut update = initial.clone();
        update.split_client_blocks = true;
        for consent in [false, true] {
            initial.try_new_peers = consent;
            for enabled in [false, true] {
                update.try_new_peers = enabled;
                let active = follow_snapshot(&initial, &update, false).unwrap();
                assert_eq!(active.try_new_peers, consent && enabled);
                assert!(active.split_client_blocks);
            }
        }
        update.chain = Chain::Mainnet;
        assert!(follow_snapshot(&initial, &update, false).is_err());
        update.chain = initial.chain;
        update.root_node_ips.clear();
        assert!(follow_snapshot(&initial, &update, false).is_err());
        let external =
            GossipConfigInner::default_for_chain(initial.chain, vec![Ipv4Addr::new(192, 0, 2, 1)])
                .unwrap();
        assert!(follow_snapshot(&initial, &external, false).is_err());
        for ip in [
            Ipv4Addr::UNSPECIFIED,
            Ipv4Addr::BROADCAST,
            Ipv4Addr::new(224, 0, 0, 1),
        ] {
            let invalid = GossipConfigInner::default_for_chain(initial.chain, vec![ip]).unwrap();
            assert!(follow_snapshot(&external, &invalid, false).is_err());
        }
        // Reloading a checkpoint stream from a public root to a
        // loopback-only list disables discovery, matching the startup
        // gate; a plain observation stream keeps it.
        let mut public = external.clone();
        public.try_new_peers = true;
        let mut local = initial.clone();
        local.try_new_peers = true;
        assert!(!follow_snapshot(&public, &local, true).unwrap().try_new_peers);
        assert!(follow_snapshot(&public, &local, false).unwrap().try_new_peers);
    }
}
