# RE-012-peer-ingress · More than one proof from a named checkpoint

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component `hl-node`. Source build on `5f17350395a0c98bf5b4a3a93e103bfa6810b5e4`
plus the edits hashed in [advance.log](advance.log). No source differences
in upstream `src/` through `8384270ccda02364d676e07fcbc9fe186c2bf92d`.
When can the receiver publish another proof without new execution data?

## Observed in #115

* The calls at 0x5a82d3c and 0x5a8438a in the worker at 0x5a82670
  reach the same [delivery path](../RE-012-node115-gossip-nv-delivery/README.md)
  at 0x5a897e0. The append at 0x5a8982e can retain a row without
  producing a batch. The page cursor survives the step at 0x5a83ca1.
* The call at 0x5a89b16 uses slot 0x64ebfc8 to reach 0x5a81650.
  The [wait check](../RE-001-node115-nv-stream-execution-wait-loop/README.md)
  loads the history base and execution round at 0x5a8182c and 0x5a8185c.
  At 0x5a81896 a committed round at or above the larger of base plus
  2,000 and execution plus 201 takes the wait path. Both sums saturate.
  A successful send writes the last sent round at 0x5a81a48 (F+0x110).
  That store leaves the execution fields alone.
* The [batch verifier](../RE-012-node115-gossip-client-batch/README.md)
  starts with the expected round and no previous digest at 0x4facdd8.
  Later rows within the same batch have a previous digest. The first
  row of a new batch needs separate anchoring in the local adapter.

## INFERRED application code

The CLI name, finite batch budget, output fields and conservative stopping
rules are local decisions. No byte equivalence or milestone credit.
`--verify-gossip` defaults to one complete batch. On bootstrap,
`--verify-batches N` substitutes for `--verify-first-batch` after the
signed release check. The same receiver drains any remaining page before
reading a new live message. Its cursor records the accepted height, round
and digest only after all checks pass. A trusted root can permit a
certificate-derived predecessor only at the first boundary. Every later
boundary must match both the round and the stored digest.

The execution snapshot never moves. The verifier rejects a lookup that
increments the shared high-round warning counter. #115 itself counts
these warnings and can refresh its history. The local adapter also stops
on a wait or a scheduled freeze. It cannot publish a partial batch crossing
a freeze. One delivered block advances height by one even if a timeout
skips many rounds. The original checkpoint remains available after errors.
No changes to the wire codec, recovered delivery, quorum or execution code.

## Evidence

Change types: non-ui

Proof of change: A loopback gap reply now supplies two complete proofs
covering three blocks and the retained live row supplies a third proof.
The same input stops at one by default or two on request. A second
signed branch at the correct round, a broken second signature, a freeze
inside a batch and a freeze exactly between batches have separate checks.
The bootstrap handoff uses a synthetic startup vote decision. The live
batch checks run with synthetic signers through the recovered verifier.

The timeout control goes from round 52 to 2,051 in one height. With the
checkpoint at 52 and base 50, a committed round of 2,049 passes while
2,050 stops before a second result. With the lower commitment, a stake
query at 2,050 stops before result three. The first draft placed a
stake query of 2,050 above its parent round of 52. The verifier correctly
rejected this as out of order. The final control uses a parent at 2,051.
An initial cross build overlapped edits and reported a missing output
field and an immutable test receiver. A fresh build includes both fixes.

Test results: The offline delivery comparison reproduced 632 cases,
129 wire bodies, 498 timer polls and 14 controls. Seven static tests,
31 node-runtime and 58 hl-node tests passed on the host. The Linux
x86-64 QEMU guest passed 46 tests including the new CLI, state handoff,
three-batch gap and timeout cases. The separate heavy RocksDB unit ran
only on macOS. The Linux binary read Testnet heights 827679734 and
827683248 with signed release 1340 and hardfork 1634 and rejected a stale
synthetic checkpoint without changing the files. The bound macOS run
connected to both default roots. Both greeting attempts timed out with
no inbound callback on either listener. No public block observed.

Runtime logs: [Selected output](advance.log) includes raw instruction
bytes without masks, exact source and executable hashes, test summaries,
boundary cases and network results. It omits build chatter and unrelated
test output. Local paths, ephemeral ports and public addresses are
normalized. Only source-built programs ran as nodes. The public status
packets establish connectivity to the RPC service. They cannot establish
block admission, chain execution or network root agreement.

## Reproduction

Use Rust 1.95.0 with locked offline dependencies. The Linux guest uses
the [same cross build setup](state-peers.md) as the prior transport runs.
The shell commands below use loopback peers and static artifact reads.

```sh
python3 tests/test_node115_nv_stream_execution_wait_loop.py -v
python3 tests/test_transport_i3911_nv_stream_exec_state_5a820d0_115.py -v
python3 research/work-items/RE-012-node115-gossip-nv-delivery/verify.py
cargo test --offline --locked --manifest-path src/node-runtime/Cargo.toml \
  --test nv_bootstrap --test nv_execution --test nv_stream --test nv_session \
  --test nv_reader --test gossip_batch -- --test-threads=1 --nocapture
cargo test --offline --locked --manifest-path src/hl-node/Cargo.toml \
  --bin hl-node --test bootstrap_gossip --test sync_gossip --test observe_gossip \
  --test verify_gossip --test gossip_override --test nonvalidator_startup \
  -- --include-ignored --test-threads=1 --nocapture
```
