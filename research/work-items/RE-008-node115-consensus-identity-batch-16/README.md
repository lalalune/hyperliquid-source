# RE-008 · #3926 · Consensus message and block record drops

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
[Batch 15](../RE-008-node115-consensus-identity-batch-15/README.md) matched the
channels of the consensus tasks but not the messages inside them. What do those
messages own, and in which order is it released?

## Evidence

Change types: non-ui

Test results: [Offline log](validation.txt) has the two-build comparison with
6,907 corruption controls and the crate tests. Repository checks run separately.

Proof of change: [Message types](source/messages.rs),
[list users](source/node.rs), [comparison](records.json),
[unlinked bodies](rebuilt.hex).

Runtime logs: [Rust tests and static ELF comparison](validation.txt).
No captured execution, chain data or networking.

## Findings

32 whole #115 FDEs, 6,907 bytes, are equal outside relocation fields and equal
in full after S + A - P. One build gives all of them.

| Dropped value | Bytes | Copies |
|---|---:|---:|
| `Message`, 376 bytes, passed between tasks | 451, 445 | 3 + 1 |
| `Outbound`, 400 bytes, sent to peers | 347 | 2 |
| `Status` | 405 | 1 |
| `Stakes`, a weight map and a validator set | 314 | 4 |
| `Committed`, a header with rows, 432 bytes | 336, 94 | 1 + 1 |
| `Loaded`, a header with buffers, 400 bytes | 304, 94 | 1 + 1 |
| Lists of `Committed`, `Loaded` and `Timeout` | 183, 92, 94 | 2 + 7 + 2 |
| `Frame` and its body and rows pair | 138, 132, 97 | 1 + 1 + 2 |
| `Stored` | 132 | 2 |

- `Message` has at least nine variants. In tag order they own a header, a split
  block, nothing, a QC, a TC, a status, nothing, one buffer and nothing.
- `Outbound` has at least seven. They own one buffer, a TC, a header, nothing, a
  QC, a status and nothing. Its header variant is 24 bytes larger than in
  `Message`.
- verify.py compares the 8 and 6 jump table entries of every copy.
- A status without a snapshot owns nothing. Otherwise it releases stakes, then
  peers, then the round map.
- Two 97-byte and one 132-byte body have no abort path after the last release.
  They match when their code shares a unit with `Arc::drop_slow`.
- The map step stays out of line once the map is also read by value. All
  message drops depend on that.
- records.json has a call path from every function to the closure packet.

These types replace the unproven `Message`, `Outbound` and `Status` layouts in
the batch 15 source.

## Limits

- All names are descriptive. Variants that own nothing have invented payloads.
  Only their position is known.
- Plain fields are padding to the known size, not recovered fields.
- The Parent, TC, inlined status and timeout list helpers are bound by symbol
  role and address, as is the stakes helper 0x2abd2a0. Of these, 0x2abd2a0,
  0x5a5bad0, 0x2cab640, 0x2dfc880 and 0x5b4e8d0 are not matched here.
- Functions that another packet registered first are compared here but not
  registered again. `research/byte-windows/fp-consensus.json` lists this
  packet's windows.
- 0x2e00b30 has the same body as the list drops, but its element type is
  unproven. It is not registered. Neither are the 43-byte bodies that occur at
  20 addresses.
- `one`, `list`, `read`, `users` and similar functions stand in for other
  users. They are not recovered code. Unwind tables were not compared.

## Reproduce from repository root

```bash
P=research/work-items/RE-008-node115-consensus-identity-batch-16
(cd "$P" && sha256sum -c MANIFEST.sha256)
python3 "$P/verify.py"
cargo +1.95.0 test --offline --locked --manifest-path src/node115-consensus/Cargo.toml
```
