// Written by templates.py from target.json. One function per template.
use std::fmt::{Display, Result, Write};

#[unsafe(no_mangle)]
pub fn t_4305ba(out: &mut dyn Write, [a0]: [&dyn Display; 1]) -> Result {
    out.write_fmt(format_args!("{}.unverified", a0))
}

#[unsafe(no_mangle)]
pub fn t_4305c8(out: &mut dyn Write, [a0, a1]: [&dyn Display; 2]) -> Result {
    out.write_fmt(format_args!("index did not increase: {} <= {}", a0, a1))
}

#[unsafe(no_mangle)]
pub fn t_43099f(out: &mut dyn Write, [a0, a1, a2, a3]: [&dyn Display; 4]) -> Result {
    out.write_fmt(format_args!("{} WARN >>> {} @@ {} @@ [root_node_ips: {}]\n\n", a0, a1, a2, a3))
}

#[unsafe(no_mangle)]
pub fn t_4309cd(out: &mut dyn Write, [a0, a1, a2, a3, a4, a5, a6]: [&dyn Display; 7]) -> Result {
    out.write_fmt(format_args!("{} WARN >>> {} @@ {} @@ [abci_time: {}] @ [wall_time: {}] @ [round: {}] @ [height: {}]\n\n", a0, a1, a2, a3, a4, a5, a6))
}

#[unsafe(no_mangle)]
pub fn t_430c15(out: &mut dyn Write, [a0]: [&dyn Display; 1]) -> Result {
    out.write_fmt(format_args!("{}_backlog_from_node", a0))
}

#[unsafe(no_mangle)]
pub fn t_430c9f(out: &mut dyn Write, [a0, a1, a2, a3, a4]: [&dyn Display; 5]) -> Result {
    out.write_fmt(format_args!("{} WARN >>> {} @@ {} @@ [n_dropped: {}] @ [peer_node_ip: {}]\n\n", a0, a1, a2, a3, a4))
}

#[unsafe(no_mangle)]
pub fn t_430cde(out: &mut dyn Write, [a0, a1, a2, a3]: [&dyn Display; 4]) -> Result {
    out.write_fmt(format_args!("{} WARN >>> {} @@ {} @@ [tcp_stream.peer_addr(): {}]\n\n", a0, a1, a2, a3))
}

#[unsafe(no_mangle)]
pub fn t_430d15(out: &mut dyn Write, [a0, a1]: [&dyn Display; 2]) -> Result {
    out.write_fmt(format_args!("invalid client block range: {}-{}", a0, a1))
}

#[unsafe(no_mangle)]
pub fn t_431a23(out: &mut dyn Write, [a0, a1]: [&dyn Display; 2]) -> Result {
    out.write_fmt(format_args!("{} connected to abci stream from {}", a0, a1))
}

#[unsafe(no_mangle)]
pub fn t_431a46(out: &mut dyn Write, [a0, a1]: [&dyn Display; 2]) -> Result {
    out.write_fmt(format_args!("{} @@ [n_total_bytes: {}]", a0, a1))
}

#[unsafe(no_mangle)]
pub fn t_431cde(out: &mut dyn Write, [a0, a1, a2, a3, a4, a5, a6, a7]: [&dyn Display; 8]) -> Result {
    out.write_fmt(format_args!("{} WARN >>> {} @@ {} @@ [abci_state.hardfork_height(): {}] @ [height: {}] @ [l1_hash: {}] @ [serialized_len: {}] @ [checkpoint_dir: {}]\n\n", a0, a1, a2, a3, a4, a5, a6, a7))
}

#[unsafe(no_mangle)]
pub fn t_431d79(out: &mut dyn Write, [a0, a1]: [&dyn Display; 2]) -> Result {
    out.write_fmt(format_args!("unexpected state hardfork version: {}, expected hardfork version: {}", a0, a1))
}

#[unsafe(no_mangle)]
pub fn t_431dbe(out: &mut dyn Write, [a0, a1, a2]: [&dyn Display; 3]) -> Result {
    out.write_fmt(format_args!("{} @@ [target: {}] @ [index: {}]", a0, a1, a2))
}

#[unsafe(no_mangle)]
pub fn t_431ddf(out: &mut dyn Write, [a0, a1, a2, a3, a4]: [&dyn Display; 5]) -> Result {
    out.write_fmt(format_args!("{} WARN >>> {} @@ {} @@ [start_round: {}] @ [end_round: {}]\n\n", a0, a1, a2, a3, a4))
}

#[unsafe(no_mangle)]
pub fn t_4326ea(out: &mut dyn Write, [a0]: [&dyn Display; 1]) -> Result {
    out.write_fmt(format_args!("invalid metadata: {}", a0))
}

#[unsafe(no_mangle)]
pub fn t_432be2(out: &mut dyn Write, [a0, a1, a2, a3]: [&dyn Display; 4]) -> Result {
    out.write_fmt(format_args!("{} WARN >>> {} @@ {} @@ [candidate_peers.len(): {}]\n\n", a0, a1, a2, a3))
}

#[unsafe(no_mangle)]
pub fn t_432c18(out: &mut dyn Write, [a0]: [&dyn Display; 1]) -> Result {
    out.write_fmt(format_args!("Publisher address:\n{}\n", a0))
}

#[unsafe(no_mangle)]
pub fn t_432c30(out: &mut dyn Write, [a0]: [&dyn Display; 1]) -> Result {
    out.write_fmt(format_args!("error loading gossip config for non-validator: {}", a0))
}

#[unsafe(no_mangle)]
pub fn t_432e72(out: &mut dyn Write, [a0, a1]: [&dyn Display; 2]) -> Result {
    out.write_fmt(format_args!("{} Home node is disabled: {}", a0, a1))
}

#[unsafe(no_mangle)]
pub fn t_433692(out: &mut dyn Write, [a0]: [&dyn Display; 1]) -> Result {
    out.write_fmt(format_args!("{}_metadata.json", a0))
}

#[unsafe(no_mangle)]
pub fn t_43378f(out: &mut dyn Write, [a0, a1, a2, a3, a4, a5]: [&dyn Display; 6]) -> Result {
    out.write_fmt(format_args!("{} WARN >>> {} @@ {} @@ [chain: {}] @ [binary_index: {}] @ [prev_downloaded_index: {}]\n\n", a0, a1, a2, a3, a4, a5))
}

#[unsafe(no_mangle)]
pub fn t_4337e8(out: &mut dyn Write, [a0]: [&dyn Display; 1]) -> Result {
    out.write_fmt(format_args!("invalid publisher visor metadata: {}", a0))
}

#[unsafe(no_mangle)]
pub fn t_433c99(out: &mut dyn Write, [a0]: [&dyn Display; 1]) -> Result {
    out.write_fmt(format_args!("failed to download new artifact: {}", a0))
}

#[unsafe(no_mangle)]
pub fn t_433ce4(out: &mut dyn Write, [a0]: [&dyn Display; 1]) -> Result {
    out.write_fmt(format_args!("active binary not socially verified: {}", a0))
}

#[unsafe(no_mangle)]
pub fn t_433d0c(out: &mut dyn Write, [a0, a1]: [&dyn Display; 2]) -> Result {
    out.write_fmt(format_args!("could not parse {}: {}", a0, a1))
}

#[unsafe(no_mangle)]
pub fn t_433d23(out: &mut dyn Write, [a0]: [&dyn Display; 1]) -> Result {
    out.write_fmt(format_args!("could not initialize time lock, starting at zero: {}", a0))
}

#[unsafe(no_mangle)]
pub fn t_433d58(out: &mut dyn Write, [a0, a1, a2]: [&dyn Display; 3]) -> Result {
    out.write_fmt(format_args!("{}/hyperliquid/abci_checkpoints/{}/{}.lz4", a0, a1, a2))
}

#[unsafe(no_mangle)]
pub fn t_433d82(out: &mut dyn Write, [a0, a1, a2]: [&dyn Display; 3]) -> Result {
    out.write_fmt(format_args!("{} @@ [committed_round: {}] @ [self.last_send_round: {}]", a0, a1, a2))
}

#[unsafe(no_mangle)]
pub fn t_434624(out: &mut dyn Write, [a0, a1]: [&dyn Display; 2]) -> Result {
    out.write_fmt(format_args!("download index did not increase: {} <= {}", a0, a1))
}

#[unsafe(no_mangle)]
pub fn t_434a02(out: &mut dyn Write, [a0]: [&dyn Display; 1]) -> Result {
    out.write_fmt(format_args!("removing unverified evm kvs checkpoint: {}", a0))
}

#[unsafe(no_mangle)]
pub fn t_434a2d(out: &mut dyn Write, [a0]: [&dyn Display; 1]) -> Result {
    out.write_fmt(format_args!("failed to parse hl-node args: {}", a0))
}

#[unsafe(no_mangle)]
pub fn t_434d8b(out: &mut dyn Write, [a0]: [&dyn Display; 1]) -> Result {
    out.write_fmt(format_args!("failed to get remote artifact index: {}", a0))
}

#[unsafe(no_mangle)]
pub fn t_434df5(out: &mut dyn Write, [a0]: [&dyn Display; 1]) -> Result {
    out.write_fmt(format_args!("could not verify candidate: {}", a0))
}

#[unsafe(no_mangle)]
pub fn t_434e14(out: &mut dyn Write, [a0, a1, a2, a3]: [&dyn Display; 4]) -> Result {
    out.write_fmt(format_args!("{} WARN >>> {} @@ {} @@ [self.rpc_node_ip: {}]\n\n", a0, a1, a2, a3))
}

#[unsafe(no_mangle)]
pub fn t_434e45(out: &mut dyn Write, [a0, a1]: [&dyn Display; 2]) -> Result {
    out.write_fmt(format_args!("{} @@ [resp: {}]", a0, a1))
}

#[unsafe(no_mangle)]
pub fn t_434e56(out: &mut dyn Write, [a0]: [&dyn Display; 1]) -> Result {
    out.write_fmt(format_args!("client_block_reader error, ending task: {}", a0))
}

#[unsafe(no_mangle)]
pub fn t_435687(out: &mut dyn Write, [a0]: [&dyn Display; 1]) -> Result {
    out.write_fmt(format_args!("{}.asc", a0))
}

#[unsafe(no_mangle)]
pub fn t_4359f6(out: &mut dyn Write, [a0]: [&dyn Display; 1]) -> Result {
    out.write_fmt(format_args!("rejecting gossip stream because {}", a0))
}

#[unsafe(no_mangle)]
pub fn t_435d62(out: &mut dyn Write, [a0]: [&dyn Display; 1]) -> Result {
    out.write_fmt(format_args!("{}/hyperliquid_data/spawn_visor_time_lock_alerter", a0))
}

#[unsafe(no_mangle)]
pub fn t_435d94(out: &mut dyn Write, [a0, a1]: [&dyn Display; 2]) -> Result {
    out.write_fmt(format_args!("bootstrap ended at round {} instead of {}, is peer malicious?", a0, a1))
}

#[unsafe(no_mangle)]
pub fn t_4369e3(out: &mut dyn Write, [a0, a1]: [&dyn Display; 2]) -> Result {
    out.write_fmt(format_args!("abci_stream from {} timed out: {}", a0, a1))
}

#[unsafe(no_mangle)]
pub fn t_436a37(out: &mut dyn Write, [a0]: [&dyn Display; 1]) -> Result {
    out.write_fmt(format_args!("Publisher wallet:\n{}\n", a0))
}

#[unsafe(no_mangle)]
pub fn t_436a4e(out: &mut dyn Write, [a0, a1]: [&dyn Display; 2]) -> Result {
    out.write_fmt(format_args!("invalid starting height={} last_applied_height={}", a0, a1))
}

#[unsafe(no_mangle)]
pub fn t_436d05(out: &mut dyn Write, [a0, a1]: [&dyn Display; 2]) -> Result {
    out.write_fmt(format_args!("writing {} data to {}", a0, a1))
}

#[unsafe(no_mangle)]
pub fn t_436d1b(out: &mut dyn Write, [a0]: [&dyn Display; 1]) -> Result {
    out.write_fmt(format_args!("[URGENT RELEASES TO VERIFY] {}", a0))
}

#[unsafe(no_mangle)]
pub fn t_436d3a(out: &mut dyn Write, [a0, a1]: [&dyn Display; 2]) -> Result {
    out.write_fmt(format_args!("client block range too large {}-{}", a0, a1))
}

#[unsafe(no_mangle)]
pub fn t_436d5d(out: &mut dyn Write, [a0, a1]: [&dyn Display; 2]) -> Result {
    out.write_fmt(format_args!("client block round too small: {} <= {}", a0, a1))
}

#[unsafe(no_mangle)]
pub fn t_437acf(out: &mut dyn Write, [a0, a1]: [&dyn Display; 2]) -> Result {
    out.write_fmt(format_args!("{} received abci greeting from {}", a0, a1))
}

#[unsafe(no_mangle)]
pub fn t_437af0(out: &mut dyn Write, [a0, a1, a2, a3]: [&dyn Display; 4]) -> Result {
    out.write_fmt(format_args!("{} WARN >>> {} @@ {} @@ [rpc_ip: {}]\n\n", a0, a1, a2, a3))
}

#[unsafe(no_mangle)]
pub fn t_437b17(out: &mut dyn Write, [a0, a1]: [&dyn Display; 2]) -> Result {
    out.write_fmt(format_args!("successfully translated abci state {} -> {}", a0, a1))
}

#[unsafe(no_mangle)]
pub fn t_437f91(out: &mut dyn Write, [a0]: [&dyn Display; 1]) -> Result {
    out.write_fmt(format_args!("could not initialize active index, starting at zero: {}", a0))
}

#[unsafe(no_mangle)]
pub fn t_437fc9(out: &mut dyn Write, [a0, a1, a2, a3, a4, a5]: [&dyn Display; 6]) -> Result {
    out.write_fmt(format_args!("{} WARN >>> {} @@ {} @@ [query_start_round: {}] @ [query_end_round: {}] @ [n_client_blocks: {}]\n\n", a0, a1, a2, a3, a4, a5))
}

#[unsafe(no_mangle)]
pub fn t_439085(out: &mut dyn Write, [a0]: [&dyn Display; 1]) -> Result {
    out.write_fmt(format_args!("no non-zipped flns {}", a0))
}

#[unsafe(no_mangle)]
pub fn t_439ce8(out: &mut dyn Write, [a0, a1, a2]: [&dyn Display; 3]) -> Result {
    out.write_fmt(format_args!("{} @@ [tcp_greeting: {}] @ [is_abci_state: {}]", a0, a1, a2))
}

#[unsafe(no_mangle)]
pub fn t_439d17(out: &mut dyn Write, [a0]: [&dyn Display; 1]) -> Result {
    out.write_fmt(format_args!("unable to query status: {}", a0))
}

#[unsafe(no_mangle)]
pub fn t_439d44(out: &mut dyn Write, [a0, a1, a2, a3]: [&dyn Display; 4]) -> Result {
    out.write_fmt(format_args!("{} WARN >>> {} @@ {} @@ [ip: {}]\n\n", a0, a1, a2, a3))
}

#[unsafe(no_mangle)]
pub fn t_439ec4(out: &mut dyn Write, [a0, a1, a2]: [&dyn Display; 3]) -> Result {
    out.write_fmt(format_args!("{} @@ [abci_minus_firewall: {}] @ [firewall_minus_abci: {}]", a0, a1, a2))
}

#[unsafe(no_mangle)]
pub fn t_439f00(out: &mut dyn Write, [a0, a1]: [&dyn Display; 2]) -> Result {
    out.write_fmt(format_args!("{}/{}.json", a0, a1))
}

#[unsafe(no_mangle)]
pub fn t_439f32(out: &mut dyn Write, [a0]: [&dyn Display; 1]) -> Result {
    out.write_fmt(format_args!("no end heights found {}", a0))
}

#[unsafe(no_mangle)]
pub fn t_439f68(out: &mut dyn Write, [a0]: [&dyn Display; 1]) -> Result {
    out.write_fmt(format_args!("n_gossip_peers clipped to {}", a0))
}

#[unsafe(no_mangle)]
pub fn t_43b023(out: &mut dyn Write, [a0, a1]: [&dyn Display; 2]) -> Result {
    out.write_fmt(format_args!("{} @@ [index: {}]", a0, a1))
}

#[unsafe(no_mangle)]
pub fn t_43b060(out: &mut dyn Write, [a0]: [&dyn Display; 1]) -> Result {
    out.write_fmt(format_args!("spawning gossip rpc: {}", a0))
}

#[unsafe(no_mangle)]
pub fn t_43b078(out: &mut dyn Write, [a0, a1, a2, a3, a4, a5]: [&dyn Display; 6]) -> Result {
    out.write_fmt(format_args!("{} WARN >>> {} @@ {} @@ [target: {}] @ [active_index: {}] @ [new_active_index: {}]\n\n", a0, a1, a2, a3, a4, a5))
}

#[unsafe(no_mangle)]
pub fn t_43b947(out: &mut dyn Write, [a0, a1]: [&dyn Display; 2]) -> Result {
    out.write_fmt(format_args!("{}/{}/hl-visor", a0, a1))
}

#[unsafe(no_mangle)]
pub fn t_43b956(out: &mut dyn Write, [a0]: [&dyn Display; 1]) -> Result {
    out.write_fmt(format_args!("unexpected publisher binary: {}", a0))
}

#[unsafe(no_mangle)]
pub fn t_43bc87(out: &mut dyn Write, [a0, a1, a2, a3, a4]: [&dyn Display; 5]) -> Result {
    out.write_fmt(format_args!("{} WARN >>> {} @@ {} @@ [ip: {}] @ [node_port: {}]\n\n", a0, a1, a2, a3, a4))
}

#[unsafe(no_mangle)]
pub fn t_43bcbc(out: &mut dyn Write, [a0]: [&dyn Display; 1]) -> Result {
    out.write_fmt(format_args!("failed to validate hardfork version: {}", a0))
}

#[unsafe(no_mangle)]
pub fn t_43be7f(out: &mut dyn Write, [a0]: [&dyn Display; 1]) -> Result {
    out.write_fmt(format_args!("unable to load node artifact, downloading: {}", a0))
}

#[unsafe(no_mangle)]
pub fn t_43bee5(out: &mut dyn Write, [a0, a1]: [&dyn Display; 2]) -> Result {
    out.write_fmt(format_args!("could not create directory {}: {}", a0, a1))
}

#[unsafe(no_mangle)]
pub fn t_43bf07(out: &mut dyn Write, [a0, a1]: [&dyn Display; 2]) -> Result {
    out.write_fmt(format_args!("{}/hyperliquid_data/replay_deploy_cold_quorum/{}.json", a0, a1))
}

#[unsafe(no_mangle)]
pub fn t_43bf66(out: &mut dyn Write, [a0, a1, a2, a3]: [&dyn Display; 4]) -> Result {
    out.write_fmt(format_args!("{} WARN >>> {} @@ {} @@ [current_node_ip: {}]\n\n", a0, a1, a2, a3))
}

#[unsafe(no_mangle)]
pub fn t_43bf96(out: &mut dyn Write, [a0]: [&dyn Display; 1]) -> Result {
    out.write_fmt(format_args!("skipping client block that could not be filled, the next client block will bootstrap it: {}", a0))
}

#[unsafe(no_mangle)]
pub fn t_43cb2c(out: &mut dyn Write, [a0, a1, a2, a3]: [&dyn Display; 4]) -> Result {
    out.write_fmt(format_args!("{} ERROR >>> {} @@ {} @@ [index: {}]\n\n", a0, a1, a2, a3))
}

#[unsafe(no_mangle)]
pub fn t_43cf6c(out: &mut dyn Write, [a0, a1, a2, a3, a4, a5]: [&dyn Display; 6]) -> Result {
    out.write_fmt(format_args!("{} WARN >>> {} @@ {} @@ [local_height: {}] @ [hardfork_height: {}] @ [latest_height: {}]\n\n", a0, a1, a2, a3, a4, a5))
}

#[unsafe(no_mangle)]
pub fn t_43d1f3(out: &mut dyn Write, [a0, a1]: [&dyn Display; 2]) -> Result {
    out.write_fmt(format_args!("using gossip config ({}): {}", a0, a1))
}

#[unsafe(no_mangle)]
pub fn t_43d26e(out: &mut dyn Write, [a0]: [&dyn Display; 1]) -> Result {
    out.write_fmt(format_args!("incoming gossip rpc request does not have v4 addr {}, skipping", a0))
}

#[unsafe(no_mangle)]
pub fn t_43d2ae(out: &mut dyn Write, [a0, a1]: [&dyn Display; 2]) -> Result {
    out.write_fmt(format_args!("client block round too large: {} > {}", a0, a1))
}

#[unsafe(no_mangle)]
pub fn t_43dfbc(out: &mut dyn Write, [a0, a1, a2, a3, a4, a5]: [&dyn Display; 6]) -> Result {
    out.write_fmt(format_args!("{} WARN >>> {} @@ {} @@ [tolerance: {}] @ [pre_fork_context: {}] @ [abci_state.exchange.locus.context: {}]\n\n", a0, a1, a2, a3, a4, a5))
}

#[unsafe(no_mangle)]
pub fn t_43e029(out: &mut dyn Write, [a0]: [&dyn Display; 1]) -> Result {
    out.write_fmt(format_args!("failed to receive evm kvs: {}", a0))
}

#[unsafe(no_mangle)]
pub fn t_43e047(out: &mut dyn Write, [a0, a1]: [&dyn Display; 2]) -> Result {
    out.write_fmt(format_args!("use an abci state within {} seconds to ensure node_ips are up to date. abci_state_time={}", a0, a1))
}

#[unsafe(no_mangle)]
pub fn t_43e0a1(out: &mut dyn Write, [a0]: [&dyn Display; 1]) -> Result {
    out.write_fmt(format_args!("response: {}", a0))
}

#[unsafe(no_mangle)]
pub fn t_43e414(out: &mut dyn Write, [a0]: [&dyn Display; 1]) -> Result {
    out.write_fmt(format_args!("could not fetch latest index: {}", a0))
}

#[unsafe(no_mangle)]
pub fn t_43f15a(out: &mut dyn Write, [a0, a1]: [&dyn Display; 2]) -> Result {
    out.write_fmt(format_args!("timeout 3 nc -zv {} {}", a0, a1))
}

#[unsafe(no_mangle)]
pub fn t_43f557(out: &mut dyn Write, [a0, a1]: [&dyn Display; 2]) -> Result {
    out.write_fmt(format_args!("failed to load gossip config file at {}: {}", a0, a1))
}

#[unsafe(no_mangle)]
pub fn t_43f63f(out: &mut dyn Write, [a0]: [&dyn Display; 1]) -> Result {
    out.write_fmt(format_args!("Not socially verified. Confirm the staging release is genuine, then set socially_verified to true in {}", a0))
}

#[unsafe(no_mangle)]
pub fn t_440402(out: &mut dyn Write, [a0, a1]: [&dyn Display; 2]) -> Result {
    out.write_fmt(format_args!("could not read abci state from {}: {}", a0, a1))
}

#[unsafe(no_mangle)]
pub fn t_440428(out: &mut dyn Write, [a0, a1, a2, a3]: [&dyn Display; 4]) -> Result {
    out.write_fmt(format_args!("{} WARN >>> {} @@ {} @@ [abci_state.height(): {}]\n\n", a0, a1, a2, a3))
}

#[unsafe(no_mangle)]
pub fn t_440603(out: &mut dyn Write, [a0]: [&dyn Display; 1]) -> Result {
    out.write_fmt(format_args!("{}_begin_block_to_commit", a0))
}

#[unsafe(no_mangle)]
pub fn t_44066c(out: &mut dyn Write, [a0, a1, a2, a3, a4]: [&dyn Display; 5]) -> Result {
    out.write_fmt(format_args!("{} WARN >>> {} @@ {} @@ [parent_round: {}] @ [last_recv_round: {}]\n\n", a0, a1, a2, a3, a4))
}

#[unsafe(no_mangle)]
pub fn t_440f30(out: &mut dyn Write, [a0, a1]: [&dyn Display; 2]) -> Result {
    out.write_fmt(format_args!("{}/{}/hl-node", a0, a1))
}

#[unsafe(no_mangle)]
pub fn t_440f3e(out: &mut dyn Write, [a0]: [&dyn Display; 1]) -> Result {
    out.write_fmt(format_args!("invalid visor metadata: {}", a0))
}

#[unsafe(no_mangle)]
pub fn t_4413c9(out: &mut dyn Write, [a0, a1, a2, a3, a4, a5]: [&dyn Display; 6]) -> Result {
    out.write_fmt(format_args!("{} WARN >>> {} @@ {} @@ [peer: {}] @ [verified_node_ips: {}] @ [candidate_peers.len(): {}]\n\n", a0, a1, a2, a3, a4, a5))
}

#[unsafe(no_mangle)]
pub fn t_441426(out: &mut dyn Write, [a0]: [&dyn Display; 1]) -> Result {
    out.write_fmt(format_args!("gossip response {}", a0))
}

#[unsafe(no_mangle)]
pub fn t_4415a7(out: &mut dyn Write, [a0]: [&dyn Display; 1]) -> Result {
    out.write_fmt(format_args!("{}_streaming", a0))
}

#[unsafe(no_mangle)]
pub fn t_4415b4(out: &mut dyn Write, [a0]: [&dyn Display; 1]) -> Result {
    out.write_fmt(format_args!("{}/hyperliquid_data/node_config.json", a0))
}

#[unsafe(no_mangle)]
pub fn t_4415d9(out: &mut dyn Write, [a0]: [&dyn Display; 1]) -> Result {
    out.write_fmt(format_args!("could not load file: {}", a0))
}

#[unsafe(no_mangle)]
pub fn t_4415f1(out: &mut dyn Write, [a0]: [&dyn Display; 1]) -> Result {
    out.write_fmt(format_args!("unexpected validator and signer changes: {}", a0))
}

#[unsafe(no_mangle)]
pub fn t_4422ea(out: &mut dyn Write, [a0, a1]: [&dyn Display; 2]) -> Result {
    out.write_fmt(format_args!("{} > {} 2>&1", a0, a1))
}

#[unsafe(no_mangle)]
pub fn t_442306(out: &mut dyn Write, [a0, a1, a2, a3, a4, a5, a6, a7]: [&dyn Display; 8]) -> Result {
    out.write_fmt(format_args!("{} WARN >>> {} @@ {} @@ [tcp_stream.peer_addr(): {}] @ [n_total_bytes: {}] @ [total_batch_duration: {}] @ [total_write_duration: {}] @ [elapsed: {}]\n\n", a0, a1, a2, a3, a4, a5, a6, a7))
}

#[unsafe(no_mangle)]
pub fn t_442559(out: &mut dyn Write, [a0]: [&dyn Display; 1]) -> Result {
    out.write_fmt(format_args!("{}_block_times", a0))
}

#[unsafe(no_mangle)]
pub fn t_4425a8(out: &mut dyn Write, [a0]: [&dyn Display; 1]) -> Result {
    out.write_fmt(format_args!("could not send response: {}", a0))
}

#[unsafe(no_mangle)]
pub fn t_4425c4(out: &mut dyn Write, [a0, a1, a2, a3]: [&dyn Display; 4]) -> Result {
    out.write_fmt(format_args!("{} @@ [target: {}] @ [active_index: {}] @ [new_active_index: {}]", a0, a1, a2, a3))
}

#[unsafe(no_mangle)]
pub fn t_443279(out: &mut dyn Write, [a0, a1]: [&dyn Display; 2]) -> Result {
    out.write_fmt(format_args!("successfully received greeting from peer, send_abci={} {}", a0, a1))
}

#[unsafe(no_mangle)]
pub fn t_4433db(out: &mut dyn Write, [a0]: [&dyn Display; 1]) -> Result {
    out.write_fmt(format_args!("client blocks query failed: {}", a0))
}

#[unsafe(no_mangle)]
pub fn t_444076(out: &mut dyn Write, [a0, a1]: [&dyn Display; 2]) -> Result {
    out.write_fmt(format_args!("could not establish abci stream from {}, retrying: {}", a0, a1))
}

#[unsafe(no_mangle)]
pub fn t_4440ac(out: &mut dyn Write, [a0, a1, a2, a3]: [&dyn Display; 4]) -> Result {
    out.write_fmt(format_args!("{} WARN >>> {} @@ {} @@ [ips: {}]\n\n", a0, a1, a2, a3))
}

#[unsafe(no_mangle)]
pub fn t_4440d0(out: &mut dyn Write, [a0]: [&dyn Display; 1]) -> Result {
    out.write_fmt(format_args!("Node({})", a0))
}

#[unsafe(no_mangle)]
pub fn t_4440da(out: &mut dyn Write, [a0]: [&dyn Display; 1]) -> Result {
    out.write_fmt(format_args!("using local AbciState: {}", a0))
}

#[unsafe(no_mangle)]
pub fn t_444282(out: &mut dyn Write, [a0]: [&dyn Display; 1]) -> Result {
    out.write_fmt(format_args!("{}/hl-visor", a0))
}

#[unsafe(no_mangle)]
pub fn t_44428e(out: &mut dyn Write, [a0]: [&dyn Display; 1]) -> Result {
    out.write_fmt(format_args!("{} time lock alerter", a0))
}

#[unsafe(no_mangle)]
pub fn t_4442a3(out: &mut dyn Write, [a0, a1]: [&dyn Display; 2]) -> Result {
    out.write_fmt(format_args!("could not save {}: {}", a0, a1))
}

#[unsafe(no_mangle)]
pub fn t_444d31(out: &mut dyn Write, [a0, a1]: [&dyn Display; 2]) -> Result {
    out.write_fmt(format_args!("{} @@ [n_bytes: {}]", a0, a1))
}

#[unsafe(no_mangle)]
pub fn t_4458f8(out: &mut dyn Write, [a0]: [&dyn Display; 1]) -> Result {
    out.write_fmt(format_args!("/tmp/binary_download_{}", a0))
}

#[unsafe(no_mangle)]
pub fn t_445910(out: &mut dyn Write, [a0]: [&dyn Display; 1]) -> Result {
    out.write_fmt(format_args!("invalid binary: {}", a0))
}

#[unsafe(no_mangle)]
pub fn t_445d88(out: &mut dyn Write, [a0, a1, a2]: [&dyn Display; 3]) -> Result {
    out.write_fmt(format_args!("{} ended, restarting in {}. See {} for output", a0, a1, a2))
}

#[unsafe(no_mangle)]
pub fn t_445dce(out: &mut dyn Write, [a0, a1, a2]: [&dyn Display; 3]) -> Result {
    out.write_fmt(format_args!("error connecting to candidate peer {} with greeting {}: {}", a0, a1, a2))
}

#[unsafe(no_mangle)]
pub fn t_445e09(out: &mut dyn Write, [a0, a1, a2, a3]: [&dyn Display; 4]) -> Result {
    out.write_fmt(format_args!("{} WARN >>> {} @@ {} @@ [ip_to_status: {}]\n\n", a0, a1, a2, a3))
}

#[unsafe(no_mangle)]
pub fn t_445e36(out: &mut dyn Write, [a0, a1]: [&dyn Display; 2]) -> Result {
    out.write_fmt(format_args!("checking reachability first before changing validator ip from {} to {}", a0, a1))
}

#[unsafe(no_mangle)]
pub fn t_445ff6(out: &mut dyn Write, [a0]: [&dyn Display; 1]) -> Result {
    out.write_fmt(format_args!("forward_client_blocks process_client_block_wire error, reconnecting to a new peer: {}", a0))
}

#[unsafe(no_mangle)]
pub fn t_446bca(out: &mut dyn Write, [a0, a1]: [&dyn Display; 2]) -> Result {
    out.write_fmt(format_args!("state hardfork version {} is newer than binary hardfork version {}", a0, a1))
}

#[unsafe(no_mangle)]
pub fn t_446f46(out: &mut dyn Write, [a0, a1, a2, a3]: [&dyn Display; 4]) -> Result {
    out.write_fmt(format_args!("{}/data/{}_loop_out/{}/{}", a0, a1, a2, a3))
}

#[unsafe(no_mangle)]
pub fn t_446f5f(out: &mut dyn Write, [a0, a1, a2, a3]: [&dyn Display; 4]) -> Result {
    out.write_fmt(format_args!("{} ERROR >>> {} @@ {} @@ [rpc_ip: {}]\n\n", a0, a1, a2, a3))
}

#[unsafe(no_mangle)]
pub fn t_446f87(out: &mut dyn Write, [a0]: [&dyn Display; 1]) -> Result {
    out.write_fmt(format_args!("{}exchange", a0))
}

#[unsafe(no_mangle)]
pub fn t_446f92(out: &mut dyn Write, [a0]: [&dyn Display; 1]) -> Result {
    out.write_fmt(format_args!("listening for incoming connections home_validator={}", a0))
}

#[unsafe(no_mangle)]
pub fn t_44724d(out: &mut dyn Write, [a0, a1]: [&dyn Display; 2]) -> Result {
    out.write_fmt(format_args!("querying client blocks [{}, {}]", a0, a1))
}

#[unsafe(no_mangle)]
pub fn t_44726e(out: &mut dyn Write, [a0, a1, a2, a3, a4]: [&dyn Display; 5]) -> Result {
    out.write_fmt(format_args!("{} @@ [committed_round: {}] @ [final_until: {}] @ [self.last_send_round: {}] @ [n_batch_blocks: {}]", a0, a1, a2, a3, a4))
}

#[unsafe(no_mangle)]
pub fn t_4482b4(out: &mut dyn Write, [a0, a1]: [&dyn Display; 2]) -> Result {
    out.write_fmt(format_args!("bad time lock for {}: {}", a0, a1))
}

#[unsafe(no_mangle)]
pub fn t_4482cd(out: &mut dyn Write, [a0]: [&dyn Display; 1]) -> Result {
    out.write_fmt(format_args!("[URGENT ERROR TO CIRCULATE WITH VALIDATORS] {}", a0))
}

#[unsafe(no_mangle)]
pub fn t_448bfe(out: &mut dyn Write, [a0]: [&dyn Display; 1]) -> Result {
    out.write_fmt(format_args!("failed to verify gpg signature: {}", a0))
}

#[unsafe(no_mangle)]
pub fn t_448ff9(out: &mut dyn Write, [a0, a1]: [&dyn Display; 2]) -> Result {
    out.write_fmt(format_args!("tcp greeting {} {}", a0, a1))
}

#[unsafe(no_mangle)]
pub fn t_44900c(out: &mut dyn Write, [a0]: [&dyn Display; 1]) -> Result {
    out.write_fmt(format_args!("peer verification failed: {}", a0))
}

#[unsafe(no_mangle)]
pub fn t_449043(out: &mut dyn Write, [a0]: [&dyn Display; 1]) -> Result {
    out.write_fmt(format_args!("connecting to peer: {}", a0))
}

#[unsafe(no_mangle)]
pub fn t_449e1c(out: &mut dyn Write, [a0]: [&dyn Display; 1]) -> Result {
    out.write_fmt(format_args!("{}_connections", a0))
}

#[unsafe(no_mangle)]
pub fn t_449fd0(out: &mut dyn Write, [a0, a1, a2]: [&dyn Display; 3]) -> Result {
    out.write_fmt(format_args!("{} @@ [round: {}] @ [current_node_ip: {}]", a0, a1, a2))
}

#[unsafe(no_mangle)]
pub fn t_44ac65(out: &mut dyn Write, [a0, a1, a2, a3, a4]: [&dyn Display; 5]) -> Result {
    out.write_fmt(format_args!("{} WARN >>> {} @@ {} @@ [stale_reason: {}] @ [node_ips: {}]\n\n", a0, a1, a2, a3, a4))
}

#[unsafe(no_mangle)]
pub fn t_44aec9(out: &mut dyn Write, [a0]: [&dyn Display; 1]) -> Result {
    out.write_fmt(format_args!("{}_by_block", a0))
}

#[unsafe(no_mangle)]
pub fn t_44aed5(out: &mut dyn Write, [a0, a1]: [&dyn Display; 2]) -> Result {
    out.write_fmt(format_args!("cold quorum l1 hash mismatch: computed={} quorum={}", a0, a1))
}

#[unsafe(no_mangle)]
pub fn t_44af09(out: &mut dyn Write, [a0, a1, a2]: [&dyn Display; 3]) -> Result {
    out.write_fmt(format_args!("{}/data/{}/{}", a0, a1, a2))
}

#[unsafe(no_mangle)]
pub fn t_44af2d(out: &mut dyn Write, [a0]: [&dyn Display; 1]) -> Result {
    out.write_fmt(format_args!("bootstrap query timeout: {}", a0))
}

#[unsafe(no_mangle)]
pub fn t_44bbbd(out: &mut dyn Write, [a0]: [&dyn Display; 1]) -> Result {
    out.write_fmt(format_args!("could not send tcp greeting, retrying: {}", a0))
}

#[unsafe(no_mangle)]
pub fn t_44bbe7(out: &mut dyn Write, [a0, a1, a2, a3, a4]: [&dyn Display; 5]) -> Result {
    out.write_fmt(format_args!("{} WARN >>> {} @@ {} @@ [checkpoint_dir: {}] @ [tcp_stream.peer_addr(): {}]\n\n", a0, a1, a2, a3, a4))
}

#[unsafe(no_mangle)]
pub fn t_44bc35(out: &mut dyn Write, [a0, a1, a2, a3, a4, a5, a6, a7]: [&dyn Display; 8]) -> Result {
    out.write_fmt(format_args!("{} WARN >>> {} @@ {} @@ [checkpoint_bundle_dir: {}] @ [tcp_stream.peer_addr(): {}] @ [total_read_duration: {}] @ [compact_duration: {}] @ [elapsed: {}]\n\n", a0, a1, a2, a3, a4, a5, a6, a7))
}

#[unsafe(no_mangle)]
pub fn t_44bccf(out: &mut dyn Write, [a0, a1, a2, a3, a4, a5]: [&dyn Display; 6]) -> Result {
    out.write_fmt(format_args!("{} WARN >>> {} @@ {} @@ [n_abci_blocks_seen: {}] @ [abci_time: {}] @ [wall_time: {}]\n\n", a0, a1, a2, a3, a4, a5))
}

#[unsafe(no_mangle)]
pub fn t_44bfb5(out: &mut dyn Write, [a0]: [&dyn Display; 1]) -> Result {
    out.write_fmt(format_args!("gossip rpc request {}", a0))
}

#[unsafe(no_mangle)]
pub fn t_44bfcb(out: &mut dyn Write, [a0, a1]: [&dyn Display; 2]) -> Result {
    out.write_fmt(format_args!("{} @@ [target: {}]", a0, a1))
}

#[unsafe(no_mangle)]
pub fn t_44c942(out: &mut dyn Write, [a0]: [&dyn Display; 1]) -> Result {
    out.write_fmt(format_args!("failed to get new peers, re-using current peers: {}", a0))
}

#[unsafe(no_mangle)]
pub fn t_44cbea(out: &mut dyn Write, [a0]: [&dyn Display; 1]) -> Result {
    out.write_fmt(format_args!("{}_block_duration", a0))
}

#[unsafe(no_mangle)]
pub fn t_44cc3e(out: &mut dyn Write, [a0]: [&dyn Display; 1]) -> Result {
    out.write_fmt(format_args!("could not save new index: {}", a0))
}

#[unsafe(no_mangle)]
pub fn t_44cc5b(out: &mut dyn Write, [a0]: [&dyn Display; 1]) -> Result {
    out.write_fmt(format_args!("visor index to error: {}", a0))
}

#[unsafe(no_mangle)]
pub fn t_44cc74(out: &mut dyn Write, [a0, a1, a2, a3, a4, a5]: [&dyn Display; 6]) -> Result {
    out.write_fmt(format_args!("{} WARN >>> {} @@ {} @@ [round: {}] @ [parent_round: {}] @ [last_recv_round: {}]\n\n", a0, a1, a2, a3, a4, a5))
}

#[unsafe(no_mangle)]
pub fn t_44ccc7(out: &mut dyn Write, [a0, a1, a2, a3]: [&dyn Display; 4]) -> Result {
    out.write_fmt(format_args!("{} @@ [round: {}] @ [parent_round: {}] @ [last_recv_round: {}]", a0, a1, a2, a3))
}

#[unsafe(no_mangle)]
pub fn t_44d9be(out: &mut dyn Write, [a0, a1]: [&dyn Display; 2]) -> Result {
    out.write_fmt(format_args!("{} @@ [checkpoint_dir: {}]", a0, a1))
}

#[unsafe(no_mangle)]
pub fn t_44d9d9(out: &mut dyn Write, [a0]: [&dyn Display; 1]) -> Result {
    out.write_fmt(format_args!("node ip to change to must match the machine's public ip: {}", a0))
}

#[unsafe(no_mangle)]
pub fn t_44dcac(out: &mut dyn Write, [a0]: [&dyn Display; 1]) -> Result {
    out.write_fmt(format_args!("sent {} client blocks", a0))
}

#[unsafe(no_mangle)]
pub fn t_44e4a6(out: &mut dyn Write, [a0]: [&dyn Display; 1]) -> Result {
    out.write_fmt(format_args!("http{}", a0))
}

#[unsafe(no_mangle)]
pub fn t_44e4bd(out: &mut dyn Write, [a0, a1]: [&dyn Display; 2]) -> Result {
    out.write_fmt(format_args!("gpg --verify {} {}", a0, a1))
}

#[unsafe(no_mangle)]
pub fn t_44e6c2(out: &mut dyn Write, [a0, a1, a2, a3, a4]: [&dyn Display; 5]) -> Result {
    out.write_fmt(format_args!("{} WARN >>> {} @@ {} @@ [addr: {}] @ [components: {}]\n\n", a0, a1, a2, a3, a4))
}

#[unsafe(no_mangle)]
pub fn t_44e6fa(out: &mut dyn Write, [a0]: [&dyn Display; 1]) -> Result {
    out.write_fmt(format_args!("testing alert: {}", a0))
}

#[unsafe(no_mangle)]
pub fn t_44ea70(out: &mut dyn Write, [a0]: [&dyn Display; 1]) -> Result {
    out.write_fmt(format_args!("no date_dirs {}", a0))
}

#[unsafe(no_mangle)]
pub fn t_44ea80(out: &mut dyn Write, [a0]: [&dyn Display; 1]) -> Result {
    out.write_fmt(format_args!("could not read request: {}", a0))
}

#[unsafe(no_mangle)]
pub fn t_44ea9b(out: &mut dyn Write, [a0, a1, a2]: [&dyn Display; 3]) -> Result {
    out.write_fmt(format_args!("got {} client blocks first={}, last={}]", a0, a1, a2))
}

#[unsafe(no_mangle)]
pub fn t_44eac4(out: &mut dyn Write, [a0]: [&dyn Display; 1]) -> Result {
    out.write_fmt(format_args!("client block send failed: {}", a0))
}

#[unsafe(no_mangle)]
pub fn t_44f1f5(out: &mut dyn Write, [a0]: [&dyn Display; 1]) -> Result {
    out.write_fmt(format_args!("failed to download: {}", a0))
}

#[unsafe(no_mangle)]
pub fn t_44f5a4(out: &mut dyn Write, [a0, a1, a2, a3, a4]: [&dyn Display; 5]) -> Result {
    out.write_fmt(format_args!("{} WARN >>> {} @@ {} @@ [url: {}] @ [body: {}]\n\n", a0, a1, a2, a3, a4))
}

#[unsafe(no_mangle)]
pub fn t_44f836(out: &mut dyn Write, [a0]: [&dyn Display; 1]) -> Result {
    out.write_fmt(format_args!("using default gossip config: {}", a0))
}

#[unsafe(no_mangle)]
pub fn t_44f86a(out: &mut dyn Write, [a0]: [&dyn Display; 1]) -> Result {
    out.write_fmt(format_args!("failed to verify client block batch: {}", a0))
}
