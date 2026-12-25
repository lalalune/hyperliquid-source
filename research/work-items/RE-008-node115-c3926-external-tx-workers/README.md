# RE-008 · #3926 · Start of the external-transaction workers (0x5a7c7d0) and forwarder drop glue (0x5a3ede0)

- Component: consensus. Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Question: how does the consensus server wire up the workers that number and forward external transactions?
- Claim status: observation for bytes, destinations, vtables and unwind records; inference for names and source shape.
  No gate is requested.

## Findings

Both #115 FDEs are equal outside relocation fields, and equal in full after S + A - P. Unwind records and exception
tables are equal too. Both functions come from one source and one build.

| Function | Bytes | Raw equal | Relocations |
|---|---:|---:|---:|
| 0x5a7c7d0, start of the workers | 2,992 | 2,715 | 83 |
| 0x5a3ede0, drop glue of the scheduled forwarder | 350 | 294 | 19 |

The function takes the server, a counted receiver (32 bytes) and a pair of senders (80 bytes), and starts three tasks:

| Order | Task name | Future | Poll | Captures |
|---|---|---|---|---|
| 1 | `external_tx_forwarder_forwarder` | 0x64b8c40, 264 bytes | 0x5a71040 | receiver of due items, clone of the plain sender |
| 2 | `external_tx_recver` | 0x64b8f00, 264 bytes | 0x5a7d380 | input, server's +0xb8, sender pair, new pair, number 0 |
| 3 | `external_tx_forwarder` | 0x64b8f20, 152 bytes | 0x5a7dce0 | new receiver, 20 bytes at +0x160, +0xb0, clone of the sender at +0x60 |

- **One constructor makes both queues and the first task.** It returns a pair of senders and a receiver. Items of the first
  queue carry a 12-byte time (24-byte slots, 0x320-byte block), those of the second do not (8-byte slots, 0x120). Both
  share the label `external_tx_forwarder` and the number 5000. This is the shape of node/src/channel.rs in the
  [scheduled forwarders](../RE-012-node115-scheduled-forwarders/README.md), here inlined.
- **The sender pair has the same type as the pair passed in,** apart from the item. Each worker captures its pair whole, so
  its body calls methods on the pair instead of naming its fields.
- **The task name is a temporary of the launch statement.** It is freed before the pair is returned, and the plain sender is
  cloned after the name is formatted.
- **The second worker's numbers start at 0** on every start of the workers.
- **The sender's address is read before the first launch** in the source, although the load is compiled to a point after it.
  The third worker uses its address before the network, which fixes the order of the captures.

## Limits

- Only 0x5a7c7d0 is registered as a window. 0x5a3ede0 was registered first by
  [RE-008-node115-alt-future-drops-2a9e0f0](../RE-008-node115-alt-future-drops-2a9e0f0/README.md) from a layout model. It
  stays here as a second, independent result: this build gives the same body from the task that owns it.
- Only the two functions in the table are compared. Callees and polls are bound by address only. The loop
  bodies in [server.rs](source/node/server.rs) are stand-ins that only use the captures. The launchers in
  [base/lib.rs](source/base/lib.rs) are stand-ins as well.
- The types behind the server's +0xb0 and +0xb8 are inferred from earlier packets and only their reference counts matter here.
- `scheduled` is inlined because it shares a codegen unit with its only caller. The `reserved` functions in
  [node/lib.rs](source/node/lib.rs) are scaffolding that produces this split with 3 units. This is not evidence about how
  #115 was split.
- Source lines of the model differ from #115. The only location used, base/src/lu.rs:215:36, is checked in #115.

## Reproduce from the repository root

Needs rustc 1.95.0, cargo, pyelftools and the vendored crates. No registry, network or captured execution.

```bash
P=research/work-items/RE-008-node115-c3926-external-tx-workers
(cd "$P" && sha256sum -c MANIFEST.sha256)
python3 -B "$P/verify.py"
```

[validation.txt](validation.txt) is its output: two clean builds, one flipped bit in every byte of both functions, changed
operands and constants, and five source edits that must not match. [Comparison](records.json), [unlinked bodies](rebuilt.hex).
