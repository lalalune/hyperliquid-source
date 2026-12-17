# RE-012 · Three message encoders · Issue #3911

Component transport. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `139edac50`. All addresses are linked ELF VAs. Does the net-utils writer
reproduce the encoders 0x2701050, 0x27013e0 and 0x2701770 for their real
message types, and can the callees left open by the
[encode-peers packet](../RE-012-i3911-tcp-write-encode-peers/README.md) be found?

## Evidence

- Change types: non-ui
- Test results: [Offline log](offline.log) has both rebuild comparisons and the corruption controls.
- Proof of change: The encode-peers packet registered 3,046 of 3,086 equal bytes and masked ten calls. [This placement](placed.hex) has 3,086 of 3,086 equal bytes and no mask.
- Runtime logs: [Static checks](offline.log) and [operands](records.json). No captured code executed.

### Reconstruction

| Encoder | Message | Caller | Two-pass encoder |
| --- | --- | --- | --- |
| 0x2701050 | EvmKvsMsg | 0x2ae3da0 | 0x232baa0 |
| 0x27013e0 | TcpGreeting | 0x2b6846e | 0x232b9b0 |
| 0x2701770 | GossipRpcRequest | 0x2b6a65f | 0x232bc10 |

Each [driver](src/bin) calls the public `write_bincode` of
[net-utils](../../../src/net-utils/src/tcp/write.rs) with one message type.
All three objects equal the registered 901-byte object of the
[shared greeting encoder](../RE-012-node115-transport-shared-encode/README.md).
The profile is the same, with 12 driver and 64 dependency codegen units.

The message types come from earlier packets on the
[snapshot pages](../RE-012-node115-gossip-evm-pages/README.md),
[peer greeting](../RE-012-node115-peer-response-queue/greeting-send/README.md)
and [status round](../RE-012-node115-local-status-round/README.md). The wrapper
code does not depend on the type, so this match does not prove the pairing.

### Placement

* The shared packet's code supplies every operand except the two-pass encoder.
* Ten functions allocate, test for tag 8 and return tag 8 in this form.
  Outside the compared range nine have exactly two direct callers. The
  remaining one is the callee.
* The scheduler check is found by the same rule among 14 clones.
* 0x58610b0 keeps the encode-peers body. Its masked call goes to one of ten
  534-byte dispatchers. Nine have one caller elsewhere, leaving 0x4e48cc0.

### Limits

Our two-pass encoders measure 325, 423 and 325 bytes against 365, 232 and
327, so those callees are not reproduced here. The nearest destructor pair
rule and the codegen-unit stand-in are inherited from the shared packet. One
message per binary is needed. A driver with all three gives 746 bytes. The
callees, data objects and exception metadata are not covered. No component
gate changes.

The test forbids reads inside the compared range during prediction. It
changes every operand, tries every other clone and flips a bit in every
compiler byte.

## Reproduce

Cached locked dependencies, Rust 1.95.0 (59807616e 2026-04-14), edition 2021
drivers, opt-level 3, ThinLTO, checked overflow, tikv-jemallocator 0.6.0 and
Tokio 1.53.1. From the repository root run

```sh
P=research/work-items/RE-012-node115-transport-message-encode
for d in a b; do
  export CARGO_TARGET_DIR="$PWD/work/message-encode-$d"
  RUSTFLAGS=-Csave-temps cargo +1.95.0 build --offline --locked --release --manifest-path "$P/Cargo.toml"
  python3 -B "$P/rebuild.py" --target-dir "$CARGO_TARGET_DIR"
done
python3 -B -m unittest -v tests.test_transport_message_encode_115
(cd "$P" && sha256sum -c MANIFEST.sha256)
```

Next, the four decode wrappers 0x26fe940, 0x26ff210, 0x26ff830 and 0x27005e0
are unregistered.
