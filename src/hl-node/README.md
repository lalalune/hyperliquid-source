# `hl-node` Unified Workspace & Binary Skeleton (Node #115)

The `hl-node` Cargo workspace builds the independently authored first-party crates with `#![forbid(unsafe_code)]`. Its gossip configuration reader uses pinned, locally vendored Serde, JSON and MessagePack libraries. The source build works offline with an empty Cargo registry.

- **Foundation (`base`)**: `node115-base` (linking 39 verified foundation micro-crates)
- **Global constants (`global_constants`)**: `global-constants`
- **Serialization (`bincode_fork`)**: `bincode-fork`
- **Storage (`db`)**: `node115-db`
- **Transport (`net_utils`)**: `net-utils`
- **Node runtime (`node`)**: `node-runtime`
- **Consensus (`node/consensus`)**: `node115-consensus`
- **Staking (`l1/staking`, `l1/c_staking`)**: `node115-staking`
- **Block execution (`l1/abci`)**: `node115-abci`, `node115-abci-checkpoint-replay-fixture`
- **Assets & quantities (`l1/asset`, `l1/qtys`)**: `node115-assets`
- **Fees & volume (`l1/fees`)**: `node115-fees`
- **Order books (`l1/book`, `l1/slab`)**: `node115-orderbook`
- **Action wire & dispatch (`l1/action`, `l1/exchange/handlers`)**: `action-wire`, `action-dispatch`
- **Clearinghouse & risk (`l1/clearinghouse`)**: `clearinghouse`
- **Exchange orchestration (`l1/exchange`)**: `exchange`
- **Vaults (`l1/vault`, `l1/sub_account`)**: `vaults`
- **DEX registry (`l1/dex_registry`)**: `dex-registry`
- **L1 shared (`l1/*`)**: `l1-shared`
- **Bridge (`l1/bridge2`, `l1/bridge_request`)**: `bridge`
- **HyperEVM (`l1/evm`)**: `evm`
- **EVM JSON-RPC (`evm_rpc`)**: `evm-rpc`
- **Info API (`info_server`)**: `info-api`
- **CLI / Startup**: `node115-cli-validators`, `node115-startup-output`

Target: Linux x86-64 node #115 (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).
Release profile sets `overflow-checks = true` per `RE-002-node115-private-forks-provenance`.

## End-to-End Local Runtime Pipelines (`src/hl-node/src/{engine,http_server,peer_loopback}.rs`)

- **Checkpoint restore and block replay (`engine.rs`, `checkpoint_dir.rs`)**: Persists LZ4 + `bincode-fork` checkpoints (`checkpoint/<height>/checkpoint.bin`), `lt_hashes.json` and metadata, and fails closed on corrupt or mismatched files. A height directory is written under a temporary name and moved into place, so a kill at any step leaves a complete checkpoint. Restoring also returns the live EVM store to the checkpoint.
- **State root**: The reduction-tree encoder and BLAKE3 code are reconstructed from #115. Its three leaves cover actual local block history, EVM KVS state and `ledgers.bin`; fixed sample leaves are not used. Staking withdrawals, spot balances, fee approvals, nonces, the block lane, trigger orders, order books, active TWAPs, the bridge and the EVM adapter's accounts, code and storage are stored in `ledgers.bin`. **The root is an integrity check for this engine's own checkpoints. It is not comparable with a #115 state root.** The separate 59-slot `Node115RootReport::compute_state_root` API returns every missing slot and no digest until all native inputs are available. The checkpoint and `NodeBlock` formats are local too.
- **Offline node (`offline.rs`)**: `run-non-validator --http-bind <IP:PORT> --data-dir <DIR>` (or `run-validator`) locks the data directory (default `hl/data`), restores state, serves the APIs and follows `override_gossip_config.json`. A loopback `POST /shutdown` stores the state and exits with 0. It has no live peers and produces no blocks.
- **[Fee schedules and trials](../../research/work-items/RE-004-i3913-node-fees/)**. Set the Main trading terms through `NodeEngine::perps_mut()`, then call `NodeEngine::provision_fee_schedule(&schedule)` before replay. A rejected schedule leaves the previous settings intact. For ordinary spot limits, provision a registered USDC market, its quote status and the placement index through `NodeEngine::spot_trades_mut().open_pairs`. Daily selection uses the previous 14 days of spot and perpetual fills. The spot weighting flag also applies to earlier spot fills. The `userFees` reply includes today, active trial terms, token-zero escrow and the next eligible date. Signed `startFeeTrial` actions use the chain, owner and rate checks of #115. A trial lasts through its end date. When the user earns equivalent rates, escrow becomes a credit. On expiry the spot ledger collects it. Checkpoints keep the separate volume histories and trial state. The engine supplies no default production schedule.
- **Signed actions in blocks (`block_actions.rs`)**: `NodeBlock::tx_payload` may hold a block time and a #115 signed action batch behind a local prefix. `noop`, `cancel`, `cancelByCloid`, `order` and [`approveBuilderFee`](../../research/work-items/RE-010-i3929-approve-builder-fee/README.md) run after signer recovery and the #115 nonce and expiry checks. A nonzero builder fee needs a market, and 100 USD in the account of the builder. [`cWithdraw`](../../research/work-items/RE-010-i3929-staking-withdrawal/README.md) queues a staking withdrawal, and a later block pays it to the spot balance of `HYPE`. [`cDeposit`](../../research/work-items/RE-010-i3929-staking-deposit/README.md) goes the other way at once. `cWithdraw` needs the begin-block period of #115, which is part of the state and has no default here. [`tokenDelegate`](../../research/work-items/RE-010-i3929-token-delegate/README.md) gives staked `HYPE` to a validator or takes it back. [`CValidatorAction`](../../research/work-items/RE-010-i3929-validator-actions/README.md) registers a validator or changes its profile. [`CSignerAction`](../../research/work-items/RE-010-i3929-signer-actions/README.md) takes the signer of a validator into or out of the jail, or votes to jail another one. All three need the [epochs](../../research/work-items/RE-010-i3929-stake-epochs/README.md) of #115, rows of stakes that blocks keep. Their period is part of the state too. [`usdClassTransfer`](../../research/work-items/RE-010-i3929-usd-class-transfer/README.md) moves USDC between the spot and the perpetual balance, except what resting orders hold as margin. It needs a market. [`usdSend`](../../research/work-items/RE-010-i3929-usd-send/README.md) sends it to the perpetual balance of another account. Its times must increase. A send to a new account pays a fee of 1 USD to the validators. [`spotSend`](../../research/work-items/RE-010-i3929-spot-send/README.md) moves a token between spot balances. Tokens other than `USDC` and `PURR` are named with their identifier, which the state has to have. A send to the EVM refuses the block. A send to a new account pays [the fee](../../research/work-items/RE-004-i3908-spot-send-fee-paid/README.md) in a token of [`quote_token_to_status`](../../research/work-items/RE-004-i3908-quote-token-status/README.md) once the state gives that map, and refuses the block otherwise. [`evmUserModify`](../../research/work-items/RE-011-i3929-account-settings/README.md) sets what `eth_usingBigBlocks` answers for an account, `setDisplayName` its name, and `spotUser` whether its spot dust is left alone. [`approveAgent`](../../research/work-items/RE-010-i3929-agents/README.md) lets another key act for an account from the next block on. A key without an account that acts for nobody is refused with `0x5b`, except for actions that a user signs as typed data. `approveAgent` needs the begin-block period, like `cWithdraw`. [`createSubAccount`, `subAccountModify` and `subAccountTransfer`](../../research/work-items/RE-010-i11358-sub-accounts/README.md) make a sub-account for an account with 100,000 USD of volume, rename it, and move USDC between the perpetual balances of both. [`subAccountSpotTransfer`](../../research/work-items/RE-010-i11358-sub-account-spot-transfer/README.md) moves a token between their spot balances, as `spotSend` does. [A key acts for a sub-account](../../research/work-items/RE-010-i11358-vault-address/README.md) of its account by naming it as the vault address of a trading action, from the block after the one that creates it. [`createVault`, `vaultTransfer`, `vaultModify` and `vaultDistribute`](../../research/work-items/RE-010-i11358-vaults/README.md) make a vault for 10,000 USD, move USDC into and out of it with the commission of its leader, change its two flags, and pay it out. Its leader trades for it through the vault address, on assets of the first DEX; a spot pair or an outcome is rejected with `0x195` and another DEX with `0x64`, as no state here has them. These actions need the state of trades and a vault without positions or orders. [`reserveRequestWeight`](../../research/work-items/RE-010-i3924-reserve-request-weight-blocks/README.md) buys request weight for the signer or another user, at 0.0005 USD for each request, which goes to the fee accounts. `userRateLimit` reports it. It needs the state of trades too. [`updateLeverage`](../../research/work-items/RE-010-i3929-update-leverage/README.md) sets the leverage and margin mode of an account in a market, which changes the margin that its orders hold. [`updateIsolatedMargin`](../../research/work-items/RE-010-i3929-update-isolated-margin/README.md) moves USDC between the perpetual balance and an isolated position. [`modify` and `batchModify`](../../research/work-items/RE-010-i3929-modify/README.md) remove an order and place another. Without the `a` flag a `Gtc` order becomes `Alo`, and if the new order fails, the old one is gone all the same. Orders need a market in `perp_ledger.rs` and go through the #115 margin checks. Margins use the [mark price](../../research/work-items/RE-010-i3929-perp-prices/README.md), and funding the oracle price. [They trade](../../research/work-items/RE-010-i3929-perp-fills/README.md) if the state has the terms of fees, which have no default here: fills then change positions, balances, fees and volume. [Limit orders on spot pairs](../../research/work-items/RE-010-i3919-spot-orders-in-blocks/README.md) against USDC rest and trade if the state also has the spot market, the quote tokens and a fee schedule. [Fees depend on volume and stake](../../research/work-items/RE-012-i11358-daily-fee-tiers/README.md) if the state has the rows of a fee schedule, and are the same for all users otherwise. Without the terms a block with an order that would trade is refused as a whole. [`scheduleCancel`](../../research/work-items/RE-010-i3929-schedule-cancel/README.md) sets a time at which the open orders of an account are canceled, with trigger orders and [spot orders](../../research/work-items/RE-010-i3919-scheduled-cancel-spot-linked/README.md). It needs the terms, for the volume of the account, and the begin-block period. [Funding](../../research/work-items/RE-010-i3929-perp-funding/README.md) is paid from samples of the books if the state has its terms too, and else the block that would pay it is refused. [`convertToMultiSigUser`](../../research/work-items/RE-010-i11358-multi-sig-users/README.md) makes an account a multi-sig user, or undoes that, with the checks of #115. Its own key then no longer signs for it (`0x124`). [`multiSig`](../../research/work-items/RE-010-i11358-multi-sig/README.md) is rejected with `0x121`, `0x12b` or `0x123` if it fails the checks before the account. For a multi-sig user it refuses the block. A block is also refused if it has any other action, an action for a vault on another DEX or a spot pair, the `f` flag or a cancel of a trigger order. Other payloads are only hashed.
- **Order snapshot (`l4_snapshot.rs`)**: `compute-l4-snapshots` writes the resting perpetual orders of a local checkpoint in the #115 JSON layout. It writes nothing when the layout needs state that is not stored: books without a market name, child orders, and trigger orders if they are requested. A name that ends in `.rmp` gives MessagePack. `/info` `fileSnapshot` writes the same file ([evidence](../../research/work-items/RE-012-i11361-l4-snapshot-replies/README.md)).
- **Referrer snapshot (`engine/referrer_states.rs`)**: `/info` `fileSnapshot` with `referrerStates` and `compute-referrer-states` write every owner of a referral code with the users that joined by it, byte for byte as #115 does ([evidence](../../research/work-items/RE-012-i11361-referrer-states-file/README.md)).
- **Sync between local processes (`loopback_sync.rs`)**: `--loopback-listen 127.x.x.x` serves stored blocks and the state root on the #115 `GossipRpc` (4002) and `AbciStream` (3999) ports. `--loopback-peers 127.x.x.x,...` follows such nodes and retries each second. Blocks are replayed on a separate engine and become visible only after they give the root stated by the peer and their checkpoint is stored. Other addresses are refused. If the state has a stake history, the blocks are [#115 `Client` records](../../research/work-items/RE-012-i11360-client-records-between-processes/README.md) whose certificates are checked against those stakes, and 4001 serves live streams with the limits of #115. A node that also listens [follows one peer on 4001](../../research/work-items/RE-012-i11360-live-stream-dialer/README.md), with the peer choice and waits of #115, passes on what it receives, and asks the others only while it has no stream. Otherwise the blocks are local to this engine, and a stated root shows that the peer is consistent, not that validators signed its blocks. The roots are local either way, so it cannot sync with a #115 node. Each peer waits up to five seconds between reads, and peers are asked in turn, so a slow one delays the rest.
- **HTTP `/health`, `/info` and `/evm` (`http_server.rs`)**: HTTP/1.1 over `std::net`, up to 64 connections. Requests that are incomplete or too large are refused. EVM methods that need imported headers, receipts or account history return an error, as does `eth_sendRawTransaction`, because the #115 public forward is disabled. Code, storage, nonces, block digests, and read-only `eth_call` / `eth_estimateGas` (through `src/evm` with the #115 30,000,000 gas cap and `CallOrEstimateGas` limiter, refusing state/block overrides and non-tip heights) are answered from local state at the current height only. A `POST /info` body is [read and refused as in #115](../../research/work-items/RE-012-i3929-info-request-body/README.md): 415, 400 or 422 with a fixed plain text. `/info` answers `exchangeStatus`, `spotMeta` and, for a given user, `spotClearinghouseState`, `delegatorSummary`, `delegations`, `maxBuilderFee`, `approvedBuilders`, `extraAgents`, `openOrders`, `frontendOpenOrders` and `clearinghouseState`. All have the layout of #115. `clearinghouseState` has the [#115 values too](../../research/work-items/RE-012-i3929-clearinghouse-state-reply/README.md) and needs a market in the state. `openOrders` and `frontendOpenOrders` ([evidence](../../research/work-items/RE-012-i3929-open-orders-reply/README.md)) fail with 500 if the user has an order whose market is not stored, as for all trigger orders. `exchangeStatus` ([evidence](../../research/work-items/RE-012-i3929-exchange-status-reply/README.md)) has the time of the latest block with actions, or 0. Height, round and state root are in `/health`. `spotClearinghouseState` and `maxBuilderFee` have the [#115 values](../../research/work-items/RE-012-i3929-spot-state-reply/README.md), and so have [`delegatorSummary`](../../research/work-items/RE-012-i3929-delegator-live-amounts/README.md) and [`delegations`](../../research/work-items/RE-012-i3929-delegations-reply/README.md). `spotMeta` is answered only while there are no tokens, because full names, contracts and fee shares of tokens are not stored. A client that is not local gets the `null` that #115 replies to `fileSnapshot`, and no file. `webData2` gets [500](../../research/work-items/RE-012-i11361-unsupported-info-responses/README.md). `maxMarketOrderNtls` is a #115 constant. Other request types return 500.
- **EVM blocks (`evm_blocks.rs`)**: An executed block has the header, the roots and the hash that #115 seals, and the block and transaction replies have [all fields of #115](../../research/work-items/RE-012-i11361-block-seal/README.md). Senders are not checked against the signatures, and a caller may give none. Blocks of older checkpoints keep their local hashes.
- **Loopback TCP Peer Sync (`peer_loopback.rs`)**: Synchronizes `GossipRpc` (`Peers`, `Status`, `ClientBlocks`), `AbciStream` greeting handshake, and `EvmKvs` batches over real `127.0.0.1` TCP sockets (`node-runtime` + `net-utils` + `bincode-fork`), converging follower and seed engines to byte-identical 32-byte BLAKE3 ABCI state roots.

### Return checks on loopback streams

For a local node serving signed blocks, the [inferred stream check](../../research/work-items/RE-012-peer-ingress/periodic.md)
uses the listener's IP for both return connections. A successful greeting
adds a connection to the peer list. The first successful ten-second
recheck sets its verified flag. This flag describes connectivity and
confers no validator authority. A failed recheck closes that stream.
The connection writer records the first success under
`node_logs/gossip_connections` in the normal `data` directory. With a
custom directory whose name differs from `data`, the writer uses
`data/node_logs/gossip_connections` inside that directory.

The [inferred return dial](../../research/work-items/RE-012-peer-ingress/deadlines.md)
allows ten seconds for the Peers RPC on 4002, including connection retries.
The wire body, decompressed body and decoder each have a 10,000-byte limit.
After a valid response the node has five seconds to connect to 4001.
It sends no message on that second connection.

## Reading peer traffic with the source build

The [RE-012 observer](../../research/work-items/RE-012-peer-ingress/README.md)
is inferred integration code. On Unix, from the repository root, build and
check the configuration offline.

```sh
cargo build --locked --offline --manifest-path src/hl-node/Cargo.toml --bin hl-node
src/hl-node/target/debug/hl-node --chain Testnet run-non-validator --observe-gossip status --dry-run
```

With permission for public traffic, remove `--dry-run`. Testnet uses the two
#115 roots unless the working directory contains `override_gossip_config.json`.
For Mainnet supply that file with explicit root addresses and a matching
chain. By default only configured roots are used.

| Value of `--observe-gossip` | Network behavior |
| --- | --- |
| `status` | Ask port 4002 for one nonempty status, falling back to the next configured root on error. |
| `watch` | Repeat the status query 30 seconds after each round of attempts until interrupted. |
| `latest` | Request just the reported consensus round from the same peer. Require one matching round and hardfork. A refusal exits with an error after the status line. |
| Positive integer | Negotiate a live stream on 4001 and read that many typed frames. A greeting alone does not count. |
| `follow` | Keep reading the stream, reconnecting on loss. |

When started with an override file, both `--observe-gossip follow` and
`--sync-gossip follow` [check for a replacement](../../research/work-items/RE-012-peer-ingress/reload.md)
at the first peer search and after an accepted stream ends. Failed
greetings retry the same list. If every greeting fails, restart to select
a new list. File checks require more than five seconds since the last
check and a newer whole-second modification time. A missing or malformed
file leaves the previous list in use. A decoded change of chain, an empty
or invalid list, or adding a remote root to a loopback-only start stops
the command. Fixed roots, status polling and bounded reads keep the
startup list.

For `status` or `watch`, the inferred [release check](../../research/work-items/RE-012-peer-ingress/release.md)
compares the reported fork version with signed metadata. For example,

```sh
src/hl-node/target/debug/hl-node --chain Testnet run-non-validator \
  --observe-gossip watch --gossip-release active
```

`active` reads the chain's index and signed metadata once at startup via
HTTPS using curl. It requires public networking and downloads no executable.
To pin a release, use `--gossip-release INDEX` with the corresponding
`node_metadata.json` in the working directory. That form also works
with `--dry-run`. A mismatch skips that peer. A long-running watcher
keeps the original pin until restarted. Agreement covers the version
only. The height, round and peer identity remain unauthenticated.

Stream modes and startup transfer accept `--gossip-bind <IPv4>`. This opens local
ports 4001 and 4002 to answer return checks from the selected peer. Both
ports must be reachable at the source address seen by that peer. There
is no listener by default. Local-chain observations require loopback.
The [listener pair](../../research/work-items/RE-012-peer-ingress/listeners.md)
stays open during discovery, retries and the handoff from a saved checkpoint
to the live stream. A reconnect to the same IP preserves pending checks.
Selecting a different IP cancels pending checks from the previous peer.
The [inferred callback handler](../../research/work-items/RE-012-peer-ingress/callbacks.md)
allows two simultaneous RPCs from the selected peer. It answers only
`Peers` with an empty list. A log entry for a connection on 4002 means
the socket reached the listener. A separate line records a successful
reply. Port 4001 accepts the connection and closes it without a payload.

Stream modes also accept `--discover-gossip` when the configuration enables
`try_new_peers` (the Testnet default). This opts into the [inferred fallback
path](../../research/work-items/RE-012-peer-ingress/named.md). After a failed
greeting the node may request `Peers` on port 4002 once per configured root.
For discovery and [status requests](../../research/work-items/RE-012-peer-ingress/callbacks.md)
the [connection retry](../../research/work-items/RE-012-peer-ingress/peers-dial.md)
waits two seconds between failed dials. One ten-second deadline covers
all dials, sleeps and the exchange. Once connected, the request is sent once.
Discovery tries at most four distinct additional addresses per run. Only flagged
entries are eligible. A flag proves no identity. Public roots exclude private
and special-use referrals. Local and loopback-only roots stay on loopback. The node never asks
referred addresses for further referrals. Rate-limit replies skip discovery.
Reloading cannot enable discovery without the command flag or reset the
four-address limit. Checkpoint streams with only loopback roots refuse
public discovery, since local fixtures can omit signed release metadata.
For example, to attempt to read one frame from Testnet with discovery enabled
and public networking authorized, run

```sh
src/hl-node/target/debug/hl-node --chain Testnet run-non-validator \
  --observe-gossip 1 --discover-gossip
```

Standard output is one JSON record per observation. Diagnostics go to
standard error. A reported height belongs to the peer. All records carry
`verified=false`. None are executed, relayed or used to update a checkpoint.
Use Ctrl-C to stop a continuous mode.

## Requesting a startup checkpoint

The [RE-012 startup adapter](../../research/work-items/RE-012-peer-ingress/startup.md)
is inferred Unix non-validator code. Use a fresh destination under a trusted
parent. A dry run checks the chain, roots, destination and any local signer
policy without opening sockets or creating the directory.

```sh
src/hl-node/target/debug/hl-node --chain Testnet run-non-validator \
  --bootstrap-gossip ./new-checkpoint --dry-run
```

Remove `--dry-run` for one shuffled pass over the configured roots.
The [inferred greeting loop](../../research/work-items/RE-012-peer-ingress/redial.md)
shares a 60-second deadline across attempts at the same root. A failed
connect, write, read or bincode decode waits two seconds before redialing.
Decoded refusals, size limits and compression errors end that loop.
The [inferred root rotation](../../research/work-items/RE-012-peer-ingress/retry.md)
waits five seconds before trying another root. An interrupted page
transfer or mismatched state digest can also move to the next root. Each
attempt starts a fresh transfer and repeats admission. A local bind or
storage error stops startup. Testnet has built-in roots. Mainnet
requires an override. On a host with reachable
inbound TCP ports 4001 and 4002, `--gossip-bind <local IPv4>` enables
the selected peer's return checks. Keep the destination private and allow
enough space for the database, staging files and compaction. The verifier
reads the persisted EVM rows one at a time.

Add `--discover-gossip` with `try_new_peers` enabled for the
[inferred startup fallback](../../research/work-items/RE-012-peer-ingress/state-peers.md).
After a failed greeting, rejected state or incomplete remote transfer,
the node can ask that configured root for `Peers` on TCP 4002. A rate-limit
reply skips the lookup. At most four distinct flagged referrals join the
remaining shuffled queue across all roots. Each state transfer goes through
fresh state and quorum checks. With `--verify-first-batch` or `--verify-batches`,
the [live stream](../../research/work-items/RE-012-peer-ingress/live-referrals.md)
starts at the configured roots after the usual root-only freshness check.
If a live greeting fails, the node can use that root's filtered startup
reply once or ask a previously unqueried root for peers. Both phases share
the four-address limit. Rate-limit replies skip discovery. Referrals
cannot supply more referrals. Both discovery and return listeners are
off by default.

Map signatures require a verified policy. Supply `node_artifact_2.json`
in the working directory or let the public bootstrap fetch the active
policy over HTTPS using curl. The policy is held in memory. An invalid
local file stops startup. A failed download permits only fixed-chain
signature lists. Peer addresses and status replies supply no trust inputs.

After signature, linked digest, chain, height and complete paired-root
checks, the node publishes `new-checkpoint/verified/` with `state.rmp`,
`lt_hashes.json`, the EVM database, `greeting_hash.bin` and `receipt.json`.
Only that final directory denotes success. A crash can leave an unpublished
`.incoming` tree. The CLI accepts canonical named snapshots and stops
before execution.

The [inferred state reader](../../research/work-items/RE-012-peer-ingress/state-wire.md)
defaults to 256 MiB per greeting. Use `--gossip-state-bytes N` with
`--bootstrap-gossip` to select 1 through 4,000,000,000 bytes. This bounds
the wire body, decompressed payload and decoder separately. Allow memory
for multiple copies and the parsed state. The header gets 40 seconds
and each 4,000,000-byte body chunk gets 20 seconds, within the same
60-second root deadline. When reopening a larger signed directory with
`--verify-gossip`, supply enough bytes again for the saved proof and
state together. The receipt cannot increase the limit.

EVM rows stream to disk with a separate 256 MiB default budget per
snapshot. With `--bootstrap-gossip`, the [inferred EVM budget](../../research/work-items/RE-012-peer-ingress/evm-budget.md)
option `--bootstrap-evm-bytes N` accepts 1 through 99,999,999,999 bytes.
Each row costs 32 bytes plus its key and value lengths. Allow additional
disk space for RocksDB and compaction. The 4,000,000-byte frame limit and
600-second transfer deadline still apply. Reopening an existing directory
checks the stored rows up to the #115 ceiling without reading a budget
from the receipt.

Adding `--gossip-release active` or a numeric pin as above checks the
state version before receiving EVM pages and publishes the signed
`node_metadata.json` alongside the verified pair. The output reports
`release_index`. No predecessor block digest is supplied.

To [verify the first live batch](../../research/work-items/RE-012-peer-ingress/handoff.md)
in the same run, select a signed release and add the inferred
`--verify-first-batch` option. This example contacts public Testnet.

```sh
src/hl-node/target/debug/hl-node --chain Testnet run-non-validator \
  --bootstrap-gossip ./new-checkpoint --gossip-release active --verify-first-batch
```

The first JSON line (`startup_checkpoint`) confirms publication. The node
releases the state connection, checks the saved EVM rows against the
admitted state, checks peer status and requests a fresh live stream.
Successful verification emits a second line (`verified_batch`) and exits.
For several batches in this same run use `--verify-batches 3` in place of
`--verify-first-batch`. Both options require a signed release at bootstrap.
The batch can include missing parents fetched by round. It leaves the
engine and checkpoint height unchanged. If a later check fails, keep
`new-checkpoint/verified` and use `--verify-gossip` with the original
numeric release index to retry. A status reply alone cannot establish
peer admission, block delivery or the resulting network state root.

## Following verified batches from a trusted checkpoint

The [RE-012 sync path](../../research/work-items/RE-012-peer-ingress/sync.md)
is inferred integration code for Unix non-validators. Use a dedicated copy
of a **trusted local engine data directory** with a complete checkpoint,
chain and fork history, stake and signer records, and a verified tip or
the initial fork boundary. The engine retains and prunes checkpoints under
its existing policy. An empty directory, a public status reply and a native
`.rmp` file cannot supply this state.

For any non-loopback root, place the chain's signed release 115
`node_metadata.json` in that data directory. The checked-in metadata passes
the Mainnet signature checks for fork 109. It fails Testnet authentication.
Never substitute the live peer's version. Only loopback-only fixtures can
omit the file, in which case the synthetic offline version 1 is required.
The writable path rejects `--gossip-release`. During a network run a
signed checkpoint older than 540 seconds, or one without a timestamped
tip, needs a status round before acquiring the writer lock. With multiple
roots two distinct replies are required. A lag of at least 20,000 blocks
or a stale fork ends startup. Bounded runs retry an insufficient round
once after two seconds. Follow mode keeps retrying.

```sh
src/hl-node/target/debug/hl-node --chain Mainnet run-non-validator \
  --sync-gossip 1 --data-dir /path/to/trusted-copy --dry-run
```

Supply a matching working-directory override as above. The dry run inspects
the checkpoint without opening a writer or connecting. Remove `--dry-run`
only to connect and advance that copy. A positive number counts complete,
verified batches. To recover a missing parent, the
[inferred block requester](../../research/work-items/RE-012-peer-ingress/deadlines.md)
retries failed connections to the selected peer at two-second intervals.
The entire request has ten seconds or the time left for bootstrap,
whichever is shorter. Once connected it sends the range only once.
The [inferred reconnect path](../../research/work-items/RE-012-peer-ingress/follow.md)
in `follow` retries a lost stream, rejected block proof or failed gap
request after 100 ms. It drops the failed peer's pending rows and split
transactions. The next connection starts at the last saved batch, even
if it ended partway through a page. A live fork mismatch, excessive
replay span or local execution or storage failure still stops the process.
Bounded runs report the first replay failure. Both forms can use
`--gossip-bind` for return checks. Neither
starts an API server or relays transactions.

Each output line identifies the saved height, round, fork and local ABCI
root. `batch_verified` refers to the reconstructed checks against local
trust inputs. `network_root_verified` remains false. To inspect the saved
directory again, use `--chain Mainnet check-reachability /path/to/trusted-copy`.
The metadata authenticates a version. Checkpoint trust is a separate input.
Live public block sync and native state-root parity remain unverified.

## Checking batches from a named checkpoint

The [RE-012 verifier](../../research/work-items/RE-012-peer-ingress/named.md)
is inferred integration code. It reads the canonical named subset of the
#115 MessagePack format without opening a writable engine. Use an
independently trusted checkpoint and place the chain's signed release
`node_metadata.json` beside it. This file is required even on loopback.
The default index is 115. For a different index supply a numeric
`--gossip-release INDEX` and an independent `--checkpoint-root` for
a single file, or use a signed startup directory. The verifier checks
the checkpoint time and freeze height. Old checkpoints need the same
status round as the signed engine before requesting a stream.
For Mainnet, provide the matching root configuration described above.

```sh
src/hl-node/target/debug/hl-node --chain Mainnet run-non-validator \
  --verify-gossip /path/to/trusted/state.rmp --tip-digest "$TRUSTED_BLOCK_DIGEST" \
  --checkpoint-root "$TRUSTED_STATE_ROOT" --dry-run
```

After the fork boundary, supply the trusted block digest, the independently
trusted state root, or both. Each is 32 bytes in hexadecimal. When both are
given, both must match. For a state root, place `lt_hashes.json`, the
native `EvmState/` RocksDB shard, or both next to the file. The
[inferred file verifier](../../research/work-items/RE-012-peer-ingress/native.md)
reads the shard read-only and requires agreement when both are present.
Use a private, stable copy with no concurrent writers. Offline
`check-reachability` still prefers the cache when present. Gossip admission
checks all 59 Exchange inputs and 16 Locus inputs before dialing.
Without a root the operator must already
trust the file. Only the exact initial fork height and round allow a zero
parent digest.

To [resume a startup checkpoint](../../research/work-items/RE-012-peer-ingress/join.md),
use the signed `node_metadata.json` saved by bootstrap, or provide it
inside the published directory. Pin the intended index independently
of the peer or receipt. For a map proof, the dry run also requires the signed
`node_artifact_2.json` policy in the working directory. The checked-in
Mainnet metadata cannot authenticate Testnet.

```sh
src/hl-node/target/debug/hl-node --chain Testnet run-non-validator \
  --verify-gossip ./new-checkpoint/verified --gossip-release "$RELEASE_INDEX" --dry-run
```

Directory mode always rechecks the saved greeting proof, linked state hash,
height, chain, paired root and release. A missing proof fails even with
explicit pins. It ignores `receipt.json`. The inferred
[restart check](../../research/work-items/RE-012-peer-ingress/receipt.md)
requires the completion marker and opens the saved EVM shard read-only.
It checks every visible row and compares all three rebuilt records with
the exact records used to verify the paired root. Keep this directory
private and free of concurrent writers. Only startup directories require
both the completion marker and the saved database. When no block digest
is pinned after the fork, the first block must extend the checkpoint round
with a valid quorum certificate for a nonzero parent digest. The verifier
still requires the complete commit proof. An optional block digest adds an
independent check on that parent.

A dry run checks local inputs and the proposer schedule. With network
access authorized, remove `--dry-run` to verify one complete batch by
default. Add the [inferred batch limit](../../research/work-items/RE-012-peer-ingress/advance.md)
`--verify-batches N` to check a positive number of complete batches.
The count includes proofs in missing parents fetched from the same peer.
Each subsequent batch must extend the preceding verified round and digest.
The node stops on a scheduled freeze or insufficient validator history.
If the requested count cannot be reached it exits with an error. Earlier
results remain valid for the supplied inputs.

A `verified_batch` line means the batch passed
the reconstructed consensus checks against the supplied state.
`matched_checkpoint_root` gives the checked root or `null` if skipped.
`signed_snapshot` identifies a reauthenticated directory. `parent_from_qc`
indicates whether the initial parent came from the certificate alone and
`first_parent_digest` reports the value. `executed` and
`network_root_verified` remain false in verification-only mode. `verified_height` counts blocks from
the original height, including when a timeout skips rounds. The verifier
leaves checkpoint files, execution history and the checkpoint position
unchanged. A new invocation restarts from the supplied checkpoint.

### Check an expected root after replay

With independently supplied initial and final state roots, the
[inferred replay path](../../research/work-items/RE-012-peer-ingress/execute.md)
can run the supported actions in memory. Choose the expected root at the
end of the requested proof batches. A saved startup directory already
supplies the authenticated initial root. The file form requires
`--checkpoint-root` even when a tip digest is pinned.

```sh
src/hl-node/target/debug/hl-node --chain Testnet run-non-validator \
  --verify-gossip ./new-checkpoint/verified --gossip-release "$RELEASE_INDEX" \
  --verify-batches 2 --replay-root "$EXPECTED_FINAL_ABCI_ROOT" --dry-run
```

The dry run checks admission and the lossless starting-state conversion.
Remove `--dry-run` to receive blocks. Each successful batch reports
`executed=true`, `execution_scope=named_checkpoint_subset` and the
projected `local_abci_root`. Only the last requested batch can report
`matched_replay_root=true`. A mismatch exits with an error before emitting
that result. No engine checkpoint is saved. `network_root_verified`
stays false because the caller supplies the comparison root.

The [state-file executor](../../research/work-items/RE-012-i11358-state-file-start/README.md)
advances eight fields. It supports noop, display name, EVM user settings,
unnamed agent approval and conversion to a multisig user. Only agent
maintenance runs among the periodic tasks. Other fields carry over from
the input, including the paired EVM records. Unsupported actions, due
scheduled cancellations, non-increasing clocks and leap-second block
timestamps stop this mode. Signed block times retain nanosecond precision
across batches. The inferred local checkpoint format uses a new tag only
when either of its last two times needs sub-millisecond precision. Older
builds cannot read that tag. Full exchange and EVM replay remain open.

The file form of `check-reachability` reports the decoded position and
reconstructs the root using a paired sidecar or adjacent EVM shard.
Success means the local state reduced to an ABCI root. The output marks
`network_root_verified=false`. Missing or invalid inputs still exit 4.

## Docker delivery (`src/hl-node/Dockerfile`)

`src/hl-node/Dockerfile` defines a pinned multi-stage Linux/amd64 source build (`rust:1.95.0-bookworm` builder compiling `hl-node` with `cargo build --offline --locked --release`, copied into `ubuntu:24.04` running as unprivileged `hluser` UID/GID `10000` with persistent `/home/hluser/hl/data` volume and `HEALTHCHECK`).

The image runs the offline node by default and reports health from `GET /health`. Like #115, the program installs no SIGTERM handler, so the image stops with SIGKILL and relies on the checkpoint rules above.

```sh
mkdir -p work
git ls-files -z -- LICENSE src rust-toolchain.toml | tar -cf work/context.tar --null -T -
docker build --platform linux/amd64 --network none -t hl-node115 -f src/hl-node/Dockerfile - < work/context.tar
docker run --network none -v hl-data:/home/hluser/hl/data hl-node115
```

[Build, health, stop, restart and negative-control output](../../research/work-items/RE-012-node115-process-signal-census/container.log). No supervisor is needed for this direct startup.

## Limitations

- This unified binary links all 23/23 reconstructed components (all 8 real first-party crates: `base`, `db`, `net_utils`, `node`, `l1`, `global_constants`, `info_server`, `evm_rpc`) and exercises offline/loopback block replay, checkpoint restart, localhost `/info` + `/evm` HTTP serving, and loopback TCP peer sync.
- 37 top-level crates of `src/` are not linked. 33 have no library, only a program that compares compiled code, mostly with stand-in types. The other four would add no behavior of #115 or would change the program: `node115-bincode-container-codec` is a second `bincode_fork`, `node115-evm-rpc-expensive-call-limiter` has a placeholder for the reload of its file, `node115-l1-block-number-precompile` sets the global allocator, and `node115-risk-available-margin` is a comparison harness named `probe`.
- Public gossip observation is opt-in. Live Mainnet/Testnet state sync and validator signing remain disabled. Full-node acceptance and binary equivalence remain open.
