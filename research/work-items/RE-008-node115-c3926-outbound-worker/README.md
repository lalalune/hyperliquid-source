# RE-008 · #3926 · Outbound worker poll (0x5a7f6f0) and its drop glue (0x5a59630)

- Component: consensus. Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Question: what source compiles to the worker that delivers queued messages to one peer?
- Claim status: observation for bytes, destinations, data and unwind records; inference for names and source shape.
  No gate is requested.

## Findings

Both #115 FDEs are equal outside relocation fields, and equal in full after S + A - P. Unwind records and exception
tables are equal too. Both functions come from one source and one build.

| Function | Bytes | Raw equal | Relocations |
|---|---:|---:|---:|
| 0x5a7f6f0, worker poll | 2,907 | 2,588 | 94 |
| 0x5a59630, drop glue of the worker | 451 | 381 | 22 |

What the worker does was already replayed in [RE-012](../RE-012-i3911-outbound-worker-replay/README.md). The model agrees
with it: 5.0 s age limit before and after the dial, 2.0 s pause after a failure, 2.0 s to connect, 20.0 s to write, and a
saturating drop count that a new connection resets. This packet adds the source shape:

- **The state is four separate values:** the client, the retry state (`failed_at`, `connected_before`, `reject_before`),
  the drop count and the queue. The flag sits at +0x158, before the 8-byte count, which one plain Rust struct would not
  give. With the client and the retry state in one struct, the client's address is formed too early.
- **The address is the first field of the client,** the stream the second, the description the third. The layout is Rust's
  own. The packet for the [client's polls](../RE-006-i3911-transport-dec24-tcp-client-polls/README.md) used `repr(C)`
  with the stream first.
- **The pause test is `>= 2.0`.** `ucomisd` with `setb` at 0x5a7fbb7 is the negation of that, not `< 2.0`.
- **Whether the client is connected is read into a variable** before both conditions are combined.
- **An item counts as dropped unless it was sent.** A sent item reaches the end of the loop body. Only a stale item leaves
  the body early.
- **Failures go through one helper** that logs and then reads the clock. Both calls share a landing pad on each of the two
  failure paths. Only the check of the cached arguments is left of the log lines.
- **Two 20-byte values and a flag are arguments that the poll copies but never reads.** The log lines are what keeps them
  alive in the model. Their origin shows in the only creator found, 0x5a7e540, which builds the future at `rsp+0x180` and
  passes it to 0x5a8fd20: +0x198 is its own 20-byte value from its state at +0x118, +0x1ac the 20-byte key of the peer's
  entry, and the flag at +0x1e8 tells whether that key is in the B-tree at its state's +0x40. It skips an entry whose key
  equals its own. The peer's port is 4003 (0xfa3). Reading the 20 bytes as validator addresses is an inference.

## Limits

- Only the two functions in the table are credited. Callees are bound by address and not compared here. The client's own
  polls do not have their #115 bodies in this build.
- Which queue functions are inlined into the poll depends on how the compiler splits a crate into codegen units. The part
  of [node/lib.rs](source/node/lib.rs) below the scaffolding comment reproduces that split: a second owner of the queue, in
  a large unit of its own, keeps the queue's drain a call. `node` has 2 units and tokio 16. This is not evidence about how
  #115 was split.
- Source locations are checked to be the #115 records at the listed lines. The model's own lines differ.
- The text of the log lines, all names and the order of the arguments that are not read are inferred.
- `lu` and `wire` are copies of the sources of the client packet; only the client struct differs (field order, `is_connected`).

## Reproduce from the repository root

Needs rustc 1.95.0, cargo, pyelftools and the vendored crates. No registry, network or captured execution.

```bash
P=research/work-items/RE-008-node115-c3926-outbound-worker
(cd "$P" && sha256sum -c MANIFEST.sha256)
python3 -B "$P/verify.py"
```

[validation.txt](validation.txt) is its output: two clean builds, one flipped bit in every byte of both functions, changed
operands and constants, and five source edits that must not match. [Comparison](records.json), [unlinked bodies](rebuilt.hex).
