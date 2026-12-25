# RE-012-i11360-rpc-peers-status-long-certs-w1

Target: Linux x86-64 node `#115` (`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).

## Scope

Bidirectional `tools/x86_115.py` interpretation of `#115` `GossipRpcResponse`
decode (`0x5aac7c0` via `0x58606f0`) -> encode (`0x5822f70` / `0x5aaac40` /
`0x5aaa810` via `0x58616b0`) -> decode stability across all three response
variants:

1. `GossipRpcResponse::Peers` (`0x4de6210` / `0x5aaa460`): empty, single,
   unsorted IPv4 order, duplicate IP last-wins, 21-row long sort, 65-row B-tree
   transition, non-minimal varints, and rejections (bad `NodeIp` variant, bad
   `bool`, truncation, budget limit).
2. `GossipRpcResponse::GossipStatus` (`0x5aabd20` / `0x5aa9850`): `None`,
   `Some { latest_consensus_round: None | Some(u64) }`, `u64::MAX` fields,
   non-minimal varints, and rejections (outer `Option<GossipStatus>` variant,
   inner `Option<Round>` variant, truncation, budget limit).
3. `GossipRpcResponse::ClientBlocks` (`0x5aac7c0` -> `0x5aaa810`): all 7
   `ClientBlocksError` variants (`0..=6`) + invalid variant `7`, invalid outer
   variant `3`, long certificates (`4..129` signers across `20->21` short->long
   sort and `64->65` array->tree transitions, duplicate signers last-wins,
   QC/TC/optional/proof, multi-block), and valid/invalid block timestamps
   (`invalid time secs=S nsecs=N`, including leap second `59` and calendar
   bounds `FIRST`/`LAST`), closing the explicit `ClientBlocks` limitation of
   `RE-012-i11360-stream-certificates-and-times/README.md`.

## Verification

- `python3 -B research/work-items/RE-012-i11360-rpc-peers-status-long-certs-w1/verify.py --self-test`
  replays all 52 vectors against `#115` `.text` and verifies all 6 `.text`
  negative controls (`peers_dedup_polarity`, `status_inner_option_budget`,
  `nanoseconds_limit`, `leap_second_polarity`, `quorum_insertion`,
  `timeout_merge`).
- `python3 -B -m unittest tests.test_rpc_peers_status_long_certs_115 -v` checks
  `MANIFEST.sha256` and runs `verify.py --self-test`.
- `cargo +1.95.0 test --offline --locked --manifest-path src/node-runtime/Cargo.toml --test rpc_peers_status_long_certs_115`
  replays all 52 vectors against `net_utils::GossipRpcResponse` and
  `node_runtime::gossip_rpc::{decode_client_blocks, encode_client_blocks}`,
  asserting exact budget charge, unread bytes, decode error text/variant, and
  canonical re-encoded bytes.
