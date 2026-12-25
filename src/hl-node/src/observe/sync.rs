//! INFERRED #115 RE-012-peer-ingress. Bridge a single admitted socket to
//! the existing non-validator receiver. Never trust status for the chain
//! anchor, fork pair, validator keys, or execution watermark.

use super::{CheckpointSync, NamedVerifier, dial, message};
use hl_node::client_block_sync::client_block_round;
use hl_node::loopback_sync::ingress::SyncFailure;
use node_runtime::{
    Chain, NodeError, NodePort,
    gossip_rpc::{query_bootstrap_blocks_with, wire::replay_parent_projection},
    peer_sync::{BootstrapReply, NvInput, NvStream, ReplayOutcome},
};
use serde_json::json;
use std::{
    io::{self, Write},
    net::{Ipv4Addr, SocketAddrV4, TcpStream},
    ops::ControlFlow,
};

pub(super) enum Source {
    Engine(Box<CheckpointSync>),
    Native(Box<NamedVerifier>),
}

// True ends the command. A transport disconnect in follow mode drops the
// unconfirmed rows and split transaction cache before the next greeting.
pub(super) fn receive(
    state: &mut Source,
    socket: &TcpStream,
    peer: Ipv4Addr,
    bind: Option<Ipv4Addr>,
    chain: Chain,
    remaining: &mut Option<u64>,
    out: &mut impl Write,
) -> io::Result<bool> {
    let (round, pair) = match &*state {
        Source::Engine(engine) => engine.tip(),
        Source::Native(native) => native.tip(),
    };
    let mut stream = NvStream::new(round);
    let mut session = stream.start_session(pair);
    let addr = SocketAddrV4::new(peer, NodePort::GossipRpc.port());
    let query = |first, last, budget| {
        let reply = query_bootstrap_blocks_with(
            |left| dial(addr, bind, left),
            addr.port(),
            first,
            last,
            budget,
        )?;
        // The peer cannot extend the requested bootstrap range.
        if let BootstrapReply::Blocks(rows) = &reply {
            if rows.iter().any(|row| {
                replay_parent_projection(&row.block.header.parent).comparison_words != pair
            }) {
                return Err(NodeError::Gossip("bootstrap hardfork mismatch".into()));
            }
            if rows
                .iter()
                .any(|row| !(first..=last).contains(&client_block_round(&row.block.header.parent)))
            {
                return Err(NodeError::Gossip(
                    "bootstrap block outside requested range".into(),
                ));
            }
        }
        Ok(reply)
    };
    loop {
        let payload = match message(socket) {
            Ok(row) => row.payload,
            Err(err) if remaining.is_none() => {
                eprintln!("{peer} stream closed: {err}");
                return Ok(false);
            }
            Err(err) => return Err(io::Error::other(err)),
        };
        // 0x5a87294: cache split transactions. Do not relay them.
        let input = session
            .accept(payload, |_| true)
            .map_err(|e| io::Error::other(format!("NV input: {e:?}")))?;
        let NvInput::Block(mut replay) = input else {
            continue;
        };
        loop {
            // INFERRED #115. Each completed batch consumes one slot,
            // even if replay still owns a page and the retained live row.
            let (flow, completed) = match state {
                Source::Engine(engine) => match engine.step(replay, query) {
                    Ok((flow, checkpoint)) => {
                        if let Some(applied) = checkpoint {
                            let row = json!({
                                "kind":"checkpoint", "peer":peer, "requested_chain":chain.as_str(),
                                "height":applied.height, "round":applied.round, "hardfork":pair,
                                "local_abci_root":applied.root, "frozen":applied.frozen,
                                "batch_verified":true, "network_root_verified":false
                            });
                            writeln!(out, "{row}")?;
                            (flow, Some(applied.frozen))
                        } else {
                            (flow, None)
                        }
                    }
                    Err(SyncFailure::Disconnect(reason)) if remaining.is_none() => {
                        // Drop this peer's suspended page, retained live row
                        // and split payloads. The next session starts at the
                        // last batch that actually reached durable storage.
                        eprintln!("{peer} replay disconnected: {reason}");
                        return Ok(false);
                    }
                    Err(failure) => return Err(failure.into()),
                },
                Source::Native(native) => {
                    let (flow, batch) = native.step(replay, query)?;
                    if let Some(batch) = batch {
                        let mut row = json!({
                            "kind":"verified_batch","peer":peer,"requested_chain":chain.as_str(),
                            "hardfork":pair,"checkpoint_height":batch.checkpoint_height,"checkpoint_round":batch.checkpoint_round,
                            "verified_height":batch.verified_height,"frozen":batch.frozen,
                            "matched_checkpoint_root":native.matched_root().as_ref().map(hl_node::engine::format_hex_32),
                            "signed_snapshot":native.signed_snapshot(),
                            "parent_from_qc":batch.parent_from_qc,
                            "first_parent_digest":hl_node::engine::format_hex_32(&batch.first_parent_digest),
                            "blocks":batch.count,"first_round":batch.first_round,"last_round":batch.last_round,
                            "last_block_digest":hl_node::engine::format_hex_32(&batch.last_digest),
                            "batch_verified":true,"network_root_verified":false,"executed":false
                        });
                        // INFERRED #115. Compare only the final requested
                        // state against the independent post-state pin.
                        if let Some(expected) = native.replay_root() {
                            let root = batch
                                .local_root
                                .ok_or_else(|| io::Error::other("missing replay root"))?;
                            let final_batch = *remaining == Some(1);
                            if final_batch && root != expected {
                                return Err(io::Error::other(format!(
                                    "replay root mismatch at height {}: computed {}, expected {}",
                                    batch.verified_height,
                                    hl_node::engine::format_hex_32(&root),
                                    hl_node::engine::format_hex_32(&expected),
                                )));
                            }
                            row["executed"] = json!(true);
                            row["execution_scope"] = json!("named_checkpoint_subset");
                            row["local_abci_root"] = json!(hl_node::engine::format_hex_32(&root));
                            row["matched_replay_root"] = json!(final_batch);
                        }
                        writeln!(out, "{row}")?;
                    }
                    (flow, batch.map(|b| b.frozen))
                }
            };
            if let Some(frozen) = completed {
                if let Some(left) = remaining {
                    *left -= 1;
                    if *left == 0 {
                        return Ok(true);
                    }
                }
                if frozen {
                    return if remaining.is_none() {
                        Ok(true)
                    } else {
                        Err(io::Error::other("checkpoint frozen before batch limit"))
                    };
                }
            }
            match flow {
                ControlFlow::Continue(next) => replay = next,
                ControlFlow::Break(ReplayOutcome::MissingAttachment(_)) => {
                    eprintln!("{peer} missing split transaction, awaiting next block");
                    break;
                }
                ControlFlow::Break(_) => break,
            }
        }
    }
}
