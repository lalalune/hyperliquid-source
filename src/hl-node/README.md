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
- **State root**: The reduction-tree encoder and BLAKE3 code are reconstructed from #115. The leaves fed to it are local. Two of them digest fixed sample values. Staking withdrawals, spot balances, fee approvals, nonces, the block lane, trigger orders, order books, active TWAPs, the bridge and the EVM adapter's accounts, code and storage have a leaf and are stored in `ledgers.bin`. **The root is an integrity check for this engine's own checkpoints. It is not comparable with a #115 state root.** The checkpoint and `NodeBlock` formats are local too.
- **Offline node (`offline.rs`)**: `run-non-validator --http-bind <IP:PORT> --data-dir <DIR>` (or `run-validator`) locks the data directory (default `hl/data`), restores state, serves the APIs and follows `override_gossip_config.json`. A loopback `POST /shutdown` stores the state and exits with 0. It has no live peers and produces no blocks.
- **Signed actions in blocks (`block_actions.rs`)**: `NodeBlock::tx_payload` may hold a block time and a #115 signed action batch behind a local prefix. `noop`, `cancel`, `cancelByCloid`, `order` and [`approveBuilderFee`](../../research/work-items/RE-010-i3929-approve-builder-fee/README.md) run after signer recovery and the #115 nonce and expiry checks. A nonzero builder fee needs a market, and 100 USD in the account of the builder. [`cWithdraw`](../../research/work-items/RE-010-i3929-staking-withdrawal/README.md) queues a staking withdrawal, and a later block pays it to the spot balance of `HYPE`. [`cDeposit`](../../research/work-items/RE-010-i3929-staking-deposit/README.md) goes the other way at once. `cWithdraw` needs the begin-block period of #115, which is part of the state and has no default here. [`tokenDelegate`](../../research/work-items/RE-010-i3929-token-delegate/README.md) gives staked `HYPE` to a validator or takes it back. [`CValidatorAction`](../../research/work-items/RE-010-i3929-validator-actions/README.md) registers a validator or changes its profile. [`CSignerAction`](../../research/work-items/RE-010-i3929-signer-actions/README.md) takes the signer of a validator into or out of the jail, or votes to jail another one. All three need the [epochs](../../research/work-items/RE-010-i3929-stake-epochs/README.md) of #115, rows of stakes that blocks keep. Their period is part of the state too. [`usdClassTransfer`](../../research/work-items/RE-010-i3929-usd-class-transfer/README.md) moves USDC between the spot and the perpetual balance, except what resting orders hold as margin. It needs a market. [`usdSend`](../../research/work-items/RE-010-i3929-usd-send/README.md) sends it to the perpetual balance of another account. Its times must increase. A send to a new account has a fee for validators in #115, and refuses the block here. [`spotSend`](../../research/work-items/RE-010-i3929-spot-send/README.md) moves a token between spot balances. Tokens other than `USDC` and `PURR` are named with their identifier, which the state has to have. A send to a new account or to the EVM refuses the block. [`evmUserModify`](../../research/work-items/RE-011-i3929-account-settings/README.md) sets what `eth_usingBigBlocks` answers for an account, `setDisplayName` its name, and `spotUser` whether its spot dust is left alone. [`approveAgent`](../../research/work-items/RE-010-i3929-agents/README.md) lets another key act for an account from the next block on. A key without an account that acts for nobody is refused with `0x5b`, except for actions that a user signs as typed data. `approveAgent` needs the begin-block period, like `cWithdraw`. [`updateLeverage`](../../research/work-items/RE-010-i3929-update-leverage/README.md) sets the leverage and margin mode of an account in a market, which changes the margin that its orders hold. [`modify` and `batchModify`](../../research/work-items/RE-010-i3929-modify/README.md) remove an order and place another. Without the `a` flag a `Gtc` order becomes `Alo`, and if the new order fails, the old one is gone all the same. Orders need a market in `perp_ledger.rs` and go through the #115 margin checks. [They trade](../../research/work-items/RE-010-i3929-perp-fills/README.md) if the state has the terms of fees, which have no default here: fills then change positions, balances, fees and volume. Without the terms a block with an order that would trade is refused as a whole. [`scheduleCancel`](../../research/work-items/RE-010-i3929-schedule-cancel/README.md) sets a time at which the open orders of an account are canceled, except trigger orders. It needs the terms, for the volume of the account, and the begin-block period. [Funding](../../research/work-items/RE-010-i3929-perp-funding/README.md) is paid from samples of the books if the state has its terms too, and else the block that would pay it is refused. A block is also refused if it has any other action, a vault address, the `f` flag or a cancel of a trigger order. Other payloads are only hashed.
- **Order snapshot (`l4_snapshot.rs`)**: `compute-l4-snapshots` writes the resting perpetual orders of a local checkpoint in the #115 JSON layout. It writes nothing when the layout needs state that is not stored: books without a market name, child orders, and trigger orders if they are requested. `.rmp` output is not implemented.
- **Sync between local processes (`loopback_sync.rs`)**: `--loopback-listen 127.x.x.x` serves stored blocks and the state root on the #115 `GossipRpc` (4002) and `AbciStream` (3999) ports. `--loopback-peers 127.x.x.x,...` follows such nodes and retries each second. Blocks are replayed on a separate engine and become visible only after they give the root stated by the peer and their checkpoint is stored. Other addresses are refused. The blocks and roots are local to this engine, so it cannot sync with a #115 node. A stated root shows that the peer is consistent, not that validators signed its blocks. Each peer waits up to five seconds between reads, and peers are asked in turn, so a slow one delays the rest.
- **HTTP `/health`, `/info` and `/evm` (`http_server.rs`)**: HTTP/1.1 over `std::net`, up to 64 connections. Requests that are incomplete or too large are refused. EVM methods that need accounts, headers, receipts or execution return an error, as does `eth_sendRawTransaction`, because the #115 public forward is disabled. Code, storage, nonces and block digests are answered from local state at the current height only. A `POST /info` body is [read and refused as in #115](../../research/work-items/RE-012-i3929-info-request-body/README.md): 415, 400 or 422 with a fixed plain text. `/info` answers `exchangeStatus`, `fileSnapshot`, `spotMeta` and, for a given user, `spotClearinghouseState`, `delegatorSummary`, `delegations`, `maxBuilderFee`, `approvedBuilders`, `openOrders`, `frontendOpenOrders` and `webData2`. `openOrders` and `frontendOpenOrders` have the [#115 layout](../../research/work-items/RE-012-i3929-open-orders-reply/README.md) and fail with 500 if the user has an order whose market is not stored, as for all trigger orders. `exchangeStatus` has the [#115 layout](../../research/work-items/RE-012-i3929-exchange-status-reply/README.md) and the time of the latest block with actions, or 0. Height, round and state root are in `/health`. `spotClearinghouseState` and `maxBuilderFee` have the [#115 values and layout](../../research/work-items/RE-012-i3929-spot-state-reply/README.md). `spotMeta` uses the #115 writer, with zero for a token identifier that the state does not have. The other replies have a local shape. `maxMarketOrderNtls` is a #115 constant. Other request types return 500.
- **Loopback TCP Peer Sync (`peer_loopback.rs`)**: Synchronizes `GossipRpc` (`Peers`, `Status`, `ClientBlocks`), `AbciStream` greeting handshake, and `EvmKvs` batches over real `127.0.0.1` TCP sockets (`node-runtime` + `net-utils` + `bincode-fork`), converging follower and seed engines to byte-identical 32-byte BLAKE3 ABCI state roots.

## Docker delivery (`src/hl-node/Dockerfile`)

`src/hl-node/Dockerfile` defines a pinned multi-stage Linux/amd64 source build (`rust:1.95.0-bookworm` builder compiling `hl-node` with `cargo build --offline --locked --release`, copied into `ubuntu:24.04` running as unprivileged `hluser` UID/GID `10000` with persistent `/home/hluser/hl/data` volume and `HEALTHCHECK`).

The image runs the offline node by default and reports health from `GET /health`. Like #115, the program installs no SIGTERM handler, so the image stops with SIGKILL and relies on the checkpoint rules above.

```sh
git ls-files -z -- src rust-toolchain.toml | tar -cf work/context.tar --null -T -
docker build --platform linux/amd64 --network none -t hl-node115 -f src/hl-node/Dockerfile - < work/context.tar
docker run --network none -v hl-data:/home/hluser/hl/data hl-node115
```

[Build, health, stop, restart and negative-control output](../../research/work-items/RE-012-node115-process-signal-census/container.log). No supervisor is needed for this direct startup.

## Limitations

- This unified binary links all 23/23 reconstructed components (all 8 real first-party crates: `base`, `db`, `net_utils`, `node`, `l1`, `global_constants`, `info_server`, `evm_rpc`) and exercises offline/loopback block replay, checkpoint restart, localhost `/info` + `/evm` HTTP serving, and loopback TCP peer sync.
- Public internet P2P gossip, live Mainnet/Testnet chain sync, and live validator signing remain disabled; no full-node network acceptance or binary-equivalence claim is made.
