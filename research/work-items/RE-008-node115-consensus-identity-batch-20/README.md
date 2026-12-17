# RE-008 · #3926 · Override watcher and peer sender

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
0x5a794a0 and 0x5a7c4d0 in `node/src/consensus/server.rs` had no matching Rust.
What do they do, and what source compiles to them?

## Evidence

Change types: non-ui

Test results: [Offline log](validation.txt) has the two-build comparison with
1,407 corruption controls and the crate tests. Repository checks run separately.

Proof of change: [Watcher](source/watch.rs) with [its settings](source/settings.rs),
[sender](source/node.rs) with [its messages](source/messages.rs),
[comparison](records.json), [unlinked bodies](rebuilt.hex),
[crate module](../../../src/node115-consensus/src/override_watch.rs).

Runtime logs: [Rust tests and static ELF comparison](validation.txt).
No captured execution, chain data or networking.

## Findings

Two whole #115 FDEs, 1,407 bytes, are equal outside relocation fields and equal
in full after S + A - P.

| Function | Bytes | Source lines of its call sites |
|---|---:|---|
| 0x5a794a0, override watcher | 642 | server.rs:732, 737 |
| 0x5a7c4d0, send to one peer | 765 | server.rs:459 |

- The watcher sleeps 5 seconds, reads `consensus_override_fraction` under a lock
  and forwards a finite value strictly below the last one. Before the first
  value the threshold is 0.6, 0.0, 0.001 or 0.6, chosen by a one-byte index.
  This confirms [the earlier study](../RE-001-node115-consensus-override-descent/README.md)
  and now has Rust in the crate.
- The sender builds the label `consensus send {kind}` and pairs the message with
  its own address, 400 bytes together. If the destination is this node, it boxes
  the pair and queues it as a task. Otherwise it calls the network under the lock
  as `send_to_destination`.
- The counted sender adds one before sending. If the channel is closed it drops
  the value first and then takes the count back.
- The message tag selects a kind that #115 prints as Tx, Tc, Block, Vote,
  Timeout, Heartbeat or HeartbeatAck. Batches 16 to 18 had the same seven
  layouts without names. Their 400-byte `Outbound` is the 376-byte message plus
  the sender's address.

## Limits

- The bodies of the lock scope, network and encoder are stand-ins. Only their
  arguments, results and addresses are compared.
- The index of the initial threshold is probably the chain. That is inferred.
- `first` to `fourth` in the sender's `codec` module, the delay's extra users and
  the codegen unit counts steer inlining. They say nothing about the node's own
  crates.
- `Node::broadcast` models 0x5a7f3a0 but gives 819 bytes instead of 840. It
  differs in how the shared buffer is built. It is not compared or registered.
- `Tx::push` 0x581b6b0 and the watcher's `Arc::drop_slow` 0x5a8cdb0 are bound by
  address and role only.
- Unwind tables were not compared.

## Reproduce from repository root

```bash
P=research/work-items/RE-008-node115-consensus-identity-batch-20
(cd "$P" && sha256sum -c MANIFEST.sha256)
python3 "$P/verify.py"
cargo +1.95.0 test --offline --locked --manifest-path src/node115-consensus/Cargo.toml
```
