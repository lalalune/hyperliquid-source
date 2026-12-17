# RE-008 · #3926 · Connection task spawner and three-way select

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Two functions of `node/src/consensus/server.rs` in the
[closure packet](../RE-008-node115-consensus-closure/README.md) had no matching
Rust: 0x5a77000 and 0x2cde180. What source shape compiles to them?

## Evidence

Change types: non-ui

Test results: [Offline log](validation.txt) has the two-build comparison with
1,520 corruption controls and the crate tests. Repository checks run separately.

Proof of change: [Spawner](source/server.rs) and [its caller](source/main.rs),
[select](source/select.rs), [comparison](records.json),
[unlinked bodies](rebuilt.hex).

Runtime logs: [Rust tests and static ELF comparison](validation.txt).
No captured execution, chain data or networking.

## Findings

Two whole #115 FDEs, 1,520 bytes, are equal outside relocation fields and equal
in full after the linker's arithmetic.

| Function | Bytes | Panic location in #115 |
|---|---:|---|
| 0x5a77000, start one connection task | 843 | server.rs:690:5 |
| 0x2cde180, poll three connections | 677 | server.rs:242:25 |

- 0x5a77000 is `tokio::spawn(async move { .. })`. It takes a 152-byte value, a
  32-byte peer, two words, a 32-byte value with a destructor, a third word and
  an `Arc`. The `Arc` is cloned: the task keeps one handle, the inner future
  gets the other.
- The spawned future is 0x14a8 bytes. Its captures are the peer, the `Arc`, the
  32-byte value and an inner future of 0x4e8 bytes at offset 0x48.
- 0x2cde180 is `tokio::select!` over three futures of 448 bytes, without
  `biased`. It spends cooperative budget, starts at a random branch and returns
  the branch index with a 184-byte event. This agrees with the control flow in
  [the earlier poll study](../RE-001-node115-consensus-three-way-poll/README.md).
- Both read tokio's `CONTEXT` as an initial-exec thread-local. The linker turns
  that load into an immediate, 0xffffeed0 in both. verify.py predicts the
  rewritten instruction and checks it through the named `gottpoff-ie-le` rule.

## Limits

- Names, field types and async bodies are stand-ins. They reproduce sizes and
  offsets, not the connection logic. `SocketAddr` for the peer is inferred from
  size and field order.
- The connection poll 0x2cc02d0 and the task's drop glue 0x5a5b750 are bound by
  address but not matched.
- The spawner needs filler modules and three codegen units. They decide which
  tokio generics are inlined before linking. Other settings gave 343, 825 or 839
  bytes. This says nothing about the node's own crates.
- The thread-local offset is read from #115, not derived from its TLS layout.
- Unwind tables were not compared.

## Reproduce from repository root

```bash
P=research/work-items/RE-008-node115-consensus-identity-batch-19
(cd "$P" && sha256sum -c MANIFEST.sha256)
python3 "$P/verify.py"
cargo +1.95.0 test --offline --locked --manifest-path src/node115-consensus/Cargo.toml
```
