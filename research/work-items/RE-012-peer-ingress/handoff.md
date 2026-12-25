# RE-012-peer-ingress · From startup state to the first live batch

Non-UI change to `hl-node` based on `75a80494752922c59a2c27d0fece1103c2cfa6ff`.
Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Can a non-validator retain the admitted startup state and verify an
incoming batch in the same run, including a missing parent?

## Target observations

[Selected disassembly and relocations](handoff-target.txt) record the input
hash, binutils versions, FDE ranges and exact commands. Each decode starts
at the FDE start. The excerpts select instructions by start address. FDE
membership alone supplies neither ownership nor equivalence.

* On the [mode 2 startup route](../RE-012-node115-nonvalidator-mode2-startup-route/README.md),
  the test at `0x2af06d9` selects the arm containing `0x2af072f` calling
  `0x2af45f0`. At `0x2af4d07` that routine calls `0x2ad7140`.
* After the page receiver, `0x2ad9fcc` calls slot `0x64e7388`, relocated
  to `0x56467d0`. The caller tests for tag `0x44`. The
  [joined digest analysis](../RE-012-node115-gossip-joined-digest/README.md)
  identifies the height load at `0x56469fe`, chain comparison at
  `0x5646ba8` and 32-byte root comparison at `0x5646c7d..0x5646cad`.
  `0x5646ef0..0x5646ef8` stores the two result words and success tag.
* The [joined state provenance](../RE-012-node115-joined-state-provenance/README.md)
  traces the builder through the caller's result layout. The loads and
  stores at `0x2af4d51`, `0x2af523a`, `0x2af5c23` and `0x2af5c28`
  carry the word to output offset `0x380`. Independently, the
  [non-validator worker](../RE-012-node115-gossip-nv-worker/README.md)
  calls the live connector at `0x5a856d1` and stores the selected IPv4
  word at `0x5a860ec`. The precise scheduling between these tasks remains open.

## Inferred integration and limits

The changes are marked `INFERRED #115 RE-012-peer-ingress` at the option,
module or function. The local CLI, timing, fresh socket, retained bytes,
disk layout, output and one-batch limit are reconstruction choices.
No change to the wire codec, signer lists, consensus checks, execution or
byte windows. No milestone credit.

* `src/hl-node/src/cli.rs` and `observe.rs` accept `--verify-first-batch`
  only on the explicit non-validator bootstrap with a signed release.
  The [usage example](../../../src/hl-node/README.md#requesting-a-startup-checkpoint)
  selects Testnet. Normal bootstrap still stops at publication.
* In `observe/bootstrap.rs` the existing state quorum and linked digest
  gates run before restore. Carry that admitted state through paired root
  verification and atomic publication. Drop the state connection and
  optional listeners, then flush the checkpoint receipt. A later failure
  retains the published directory. No retry of the completed state phase.
* `observe/bootstrap/receipt.rs` shares the post-admission checks with
  restart. The fresh path uses the admitted bytes and the release index
  selected at launch. It checks the saved release, paired root, actual
  EVM records and peer status before using the existing live receiver.
  The [independent restart path](join.md) still rechecks the saved proof.
  Neither path takes trust from `receipt.json`. See also the
  [persisted database check](receipt.md) and [release checks](release.md).
* The verifier can request missing parents. A verified batch does not
  advance the engine or establish the next network root. The bounded
  startup budgets and named checkpoint projection still apply.

## Reproduction and controls

```sh
cargo test --locked --offline --manifest-path src/hl-node/Cargo.toml \
  --bin hl-node --test bootstrap_gossip --test verify_gossip \
  --test observe_gossip --test sync_gossip -- --nocapture --test-threads=1
cargo test --locked --offline --manifest-path src/node-runtime/Cargo.toml \
  --test nv_bootstrap --test gossip_live_reload --test gossip_startup \
  --test local_status_round --test nv_session --test nv_stream --test nv_reader \
  -- --nocapture --test-threads=1
```

* `src/hl-node/tests/bootstrap_gossip.rs` checks missing, repeated, inline
  and unpaired options, wrong release index, dry runs and malformed and
  unsigned replies. The [previous executable](handoff-negative.log)
  rejected the new positive case as an unknown option.
* `src/hl-node/src/observe/bootstrap/tests/handoff.rs` shares the synthetic
  signer history with `tests/verify_gossip.rs` through `tests/qc_cluster/named.rs`.
  **Only the test substitutes the startup vote outcome.** It checks the
  expected linked vote at height 11. The real #115 Mainnet release,
  EVM transfer, database, status, stream, gap fetch and block verification
  paths run on loopback. The first socket reaches EOF before status.
  A stale fork stops before live connection. A modified parent signature
  prevents batch output. The successful case requests round 51 after
  receiving 52 and checks the final digest. All three retain the state.
  Linux also reuses the callback bind address on both ports.
* [Host tests and public attempt](handoff-checks.log) and
  [Linux x86-64 tests](handoff-linux.log) include build hashes. Cargo
  used the locked dependencies. Linux used a GNU target and SSSE3 C++
  objects under QEMU TCG. Only the first Linux guest used public networking,
  for status. The runtime and process exchange guests used `-nic none`.
  The host passed 268 Rust and 16 Python tests. Linux passed 101 Rust
  tests. The three target checks rejected all 10 startup corruptions,
  checked 365 instructions with 6 encoding controls, and reproduced
  404 worker cases with 13 changed outcomes under mutation.
  Logs redact local paths and public root IPs and collapse repeated
  synthetic freeze warnings. The captured node was never executed.

Public Testnet returned status on 4002. The signed release pinned index
1340 and hardfork 1634. The live macOS bootstrap authenticated the signed
policy at index 16 with 92 signers. Both roots accepted TCP on 4001 and
closed before a complete state greeting. The command exited 4 with no
output directory. The cause is unknown. A public signed state followed
by a verified block is still required. These results establish neither
public sync nor full-suite success or binary equivalence.
