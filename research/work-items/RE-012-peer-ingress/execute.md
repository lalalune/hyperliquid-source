# RE-012-peer-ingress · Execute a verified batch from its admitted state

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component `hl-node`. Integration base
`07f0fa126c2b7ffc97ea3b5d3b8a93d87adb3aad`.
The subsequent main commit `40f9ee9d03` left `src` unchanged.
Can the receiver apply the same Client rows it just verified, starting
from the very bytes whose Exchange and EVM root it matched?

## Observations

The [state-file start analysis](../RE-012-i11358-state-file-start/README.md)
identifies the call to 0x5483850 at 0x5a04fe9. The comparisons of date,
seconds and nanoseconds at 0x548388c, 0x5483899 and 0x54838a6 precede
the clock updates. The height increment at 0x54838d7 and the round
store at 0x54838f1 follow. Admission increments attempts before nonce
lookup at 0x5484b99. A successful nonce check also reaches the admitted
counter at 0x5484bfd. Rechecked all 41 instruction and call anchors and
41 altered-byte controls. [Selected bytes and logs](execute.log) use
linked virtual addresses and no instruction masks.

The [named receiver](advance.md) previously discarded the decoded rows
after checking each proof. A generic local engine can start at genesis
even when a separate input snapshot has a later height. Also, its private
ledger digest covers local data and cannot stand in for a named ABCI
root. A replay therefore needs both the admitted state and the exact
paired EVM records.

## INFERRED integration and limits

* The optional `--replay-root HEX` is the expected **final** root supplied
  independently of the peer. A single-file start also requires a separate
  `--checkpoint-root`. Saved startup directories use the existing proof,
  release, database and paired-root checks. A dry run checks local startup
  only. The final pin is compared after the last requested proof.
* The private engine starts through the read-only inspector and must be
  empty. Convert the admitted named object to the existing state-file
  ledgers and back. Require identical bytes before accepting any replay.
  Seed the verified tip only after the first parent and proof pass.
  Subsequent batches go through the same parent and history checks.
* Apply all Clients through `NodeEngine::apply_verified_clients`. Reject
  the local action envelope on this route. An error drops the private
  engine, including any earlier rows applied within the failed batch.
  Check count, height, round, digest and freeze status before projecting
  changes onto the original state. Only the visibility of
  `state_start::update` changed. Its implementation, the engine, the
  ledger format, consensus checks and packet decoders are unchanged.
* Recompute the 59 Exchange slots with the 16 Locus children and the
  original checked EVM hashes. No supported action writes that shard.
  `execution_scope=named_checkpoint_subset` describes a partial executor.
  Eight fields advance, nine are read and 57 pass through. The existing
  restrictions on action kinds, time resolution and due cancellations
  remain. Unimplemented periodic work, new-row ordering and native EVM
  execution leave open sources of divergence. No disk checkpoint is
  advanced, no validator history is synthesized, and an operator pin
  cannot establish `network_root_verified`. No byte credit or acceptance
  gate changes.

## Evidence

Change types: non-ui

Proof of change: A synthetic Mainnet fixture on loopback starts at height
13 and round 52. A separately driven state-file engine applies an empty
block and a signed display-name action through its local action path.
The test decodes both outputs, checks the clocks, heights, rounds,
admission count and name, and obtains the two roots through the file
inspector. The gossip path receives the action in a signed wire bundle
and checks the same two results. The paths share the reconstructed
executor and root reduction. This tests the handoff and is not an
independent oracle for the full exchange.

Synthetic post-admission replay reproduces both roots after the input
file is replaced. Only this fixture supplies the startup vote decision.
Other cases reject a stale final pin, damaged second signature, local
envelope, unreadable second row, invalid or missing pins and an occupied
height-zero directory. Failure after a good row leaves the receiver at
the original round and the discarded engine cannot be reused.
The occupied-directory test originally created a competing EVM shard
and correctly failed the paired-root comparison first. It now creates
only the local checkpoint.

The first run failed even on a fresh directory. The pre-fix Linux
`state_file_start` restart test independently reproduced that result.
The old encoder emitted the coverage flag at genesis. A temporary local
guard compared against a fresh ledger. Upstream `70aab5f5cf` fixed the
encoding while this work was in progress. The temporary guard was
removed before rebuilding and repeating the tests.

Test results: 62 tests passed on macOS, including the large synthetic
RocksDB case. In the Linux x86-64 guest 36 passed, including all five
state-file startup tests. The large RocksDB case was skipped there.
Both runs matched the expected roots at heights 14 and 15. In the guest
a synthetic Testnet input passed local admission in a dry run. Live
admission refused it as too far behind with exit 4. The state file and
the EVM sidecar retained their original hashes. Two separate Testnet
status reads returned heights 827702507 and 827706478.

Runtime logs: [Selected transcripts](execute.log) include both executable
hashes, the original Linux failure, the interim guest totals and the
integrated runs. Build chatter and unrelated cases are omitted. Paths
and public addresses are normalized. Only source builds ran as nodes.
The public status checks do not establish live block delivery.

## Reproduction

Use Rust 1.95.0 and locked offline dependencies. The Linux x86-64 run
uses the [existing guest setup](state-peers.md). The commands below use
static target bytes and local fixtures.

```sh
python3 research/work-items/RE-012-i11358-state-file-start/verify.py
cargo test --offline --locked --manifest-path src/hl-node/Cargo.toml \
  --bin hl-node --test state_file_start --test node115_real_format_replay_11359 \
  --test bootstrap_gossip --test sync_gossip --test observe_gossip \
  --test verify_gossip --test gossip_override --test nonvalidator_startup \
  -- --include-ignored --test-threads=1 --nocapture
```
