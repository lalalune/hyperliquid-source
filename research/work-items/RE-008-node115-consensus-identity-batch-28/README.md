# RE-008 · #3926 · Consensus broadcast

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
How does a consensus server in `node/src/consensus/server.rs` send a message to every peer?
What source compiles to that?

## Evidence

Change types: non-ui

Test results: [Offline log](validation.txt) has the two-build comparison with
1,605 corruption controls, the source control and the crate tests. Repository checks run separately.

Proof of change: [Functions](source/node.rs) with [the message types](source/messages.rs),
[comparison](records.json), [unlinked bodies](rebuilt.hex).

Runtime logs: [Rust tests and static ELF comparison](validation.txt).
No captured execution, private keys, chain data or networking.

## Findings

Two whole #115 FDEs are equal outside relocation fields and equal in full after S + A - P.

| Function | Bytes | Status |
|---|---:|---|
| 0x5a7f3a0, send a message to every peer | 840 | new |
| 0x5a7c4d0, send a message to one peer | 765 | registered by [batch 20](../RE-008-node115-consensus-identity-batch-20/README.md), rebuilt here from the same source |

- A broadcast adds the node's own address to the message and encodes it once, into an
  `Arc<Vec<u8>>` that all receivers share.
- The node then queues the message for itself, and after that hands the encoding to the network
  in a lock scope named `broadcast`. A closed queue drops the node's own copy and does not stop
  the broadcast. A [static packet](../RE-001-node115-consensus-local-delivery/README.md) read the
  same order from the disassembly.
- The encoder's second argument is false, so it does not enter a blocking region. Its label is
  `consensus broadcast {kind}`. The encoder 0x58610b0 ignores the label.
- The code fits a **library** crate. `Arc::drop_slow` is called through the GOT, yet the compiler
  knew that it does not keep its argument. In trials that are not part of the verifier, a binary
  crate gave a direct call, and a `drop_slow` from another crate added a 400-byte copy.

The verifier also compares both label templates, both scope names and the two source locations,
lines 459 and 472 of `server.rs`.

## Limits

- **How #115 writes the shared buffer is open.** The model spells out the counts and the value of
  the `Arc` as one literal and converts it with `Arc::from_raw`. With `Arc::new` the broadcast is
  709 bytes, which the verifier checks. All six direct calls to 0x58610b0 and 0x5861530 have
  the literal's form in #115, so a shared helper is likely. No ordinary `Arc` constructor
  that was tried gives it.
- The encoder, the lock scopes and the network calls are stand-ins. Only their arguments and
  addresses are compared. Their repeated calls only keep them too large to inline.
- The functions `first` to `fourth`, the module `other` and the five codegen units steer the
  split into units. They are scaffolding and not findings about the node's source.
- Source locations are checked in #115. The model is another file, so its own differ.
- Names are inferred. Unwind tables were not compared.

## Reproduce from repository root

```bash
P=research/work-items/RE-008-node115-consensus-identity-batch-28
(cd "$P" && sha256sum -c MANIFEST.sha256)
python3 "$P/verify.py"
cargo +1.95.0 test --offline --locked --manifest-path src/node115-consensus/Cargo.toml
```
