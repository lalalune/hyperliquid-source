# RE-008 · #3926 · Consensus connection task poll (0x2af9c10)

- Component: consensus. Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Question: what does the task started by the connection admission at 0x29f7780 do, and what source compiles to it?
- Claim status: observation for bytes, destinations and data; inference for names and source shape. No gate is
  requested.

## Findings

The whole #115 FDE is equal outside relocation fields, and equal in full after S + A - P.

| Function | Bytes | Raw equal | Relocations |
|---|---:|---:|---:|
| 0x2af9c10, task of an external transaction connection | 1,327 | 1,153 | 44 |

- The task reads frames in a loop. Each read gets the label `consensus connection bytes {ip}:{port}` and a limit of
  11,000,000 bytes (0xa7d8c0).
- Each frame's length goes to the rate limiter 0x595ec00 with the address of the peer, the current time and the
  constant 10,000. A frame over the limit is dropped without an answer. Any other frame is sent on whole.
- A read error ends the loop. The task then takes the lock and lowers the count for its `(IpAddr, u16)` key by one,
  saturating at zero. [Admission](../RE-008-node115-c3926-connection-admission/README.md) raised that count.
- The task and both admission functions come exact from **one source and one build**, so all three belong to the same
  generic code. The spawn is at `node/src/consensus/server.rs` 605:5, the async block at 605:18, the send at 613:50.
- The handler of a frame returns an `Option`, and the generic code sends the message if there is one. The sibling task
  at 0x2af8be0 has the same send location and tests for `None` just before it.

## What decided it

| Change to the model | Effect |
|---|---|
| edition 2021 instead of 2024 | the poll block moves behind the code that builds the label |
| handler sends by itself, no `Option` | the message has no stack slot of its own |
| `counts.lock().get_mut(..)` in one expression | 1,332 bytes: one cleanup pad more |
| `get_mut` of the map marked `#[inline]` | the ring's capacity is read twice |

Only the third row is a control in the verifier. The others are trials from the search. Edition 2024 was also needed in
[RE-015 batch 8](../RE-015-node115-info-api-identity-batch-8/README.md).

## Limits

- The reader, limiter, clock, sender, map entry, spawn and drop bodies are stand-ins. Only their arguments and addresses
  are compared. The meaning of 10,000 and of the limiter's result rests on this caller and the limiter's own packets.
- Peer, name and socket address are captured by the task but not used by this instance. Where the source mentions
  them is open.
- `others` in the model gives stand-ins a second caller, so that they stay separate functions, as in #115.
- Unwind tables are not registered. The call sites and pads were compared by hand during the search.
- The build uses 16 codegen units, rustc's default for release. With 4 and 8 the poll does not match.

## Reproduce from the repository root

Needs rustc 1.95.0, cargo, pyelftools and the vendored crates. No registry, network or captured execution.

```bash
P=research/work-items/RE-008-node115-c3926-connection-task
(cd "$P" && sha256sum -c MANIFEST.sha256)
python3 -B "$P/verify.py"
```

[validation.txt](validation.txt) is its output: two independent builds, 1,327 one-bit corruptions and five source
edits that must not match. [Source](source/server.rs), [comparison](records.json), [unlinked body](rebuilt.hex).
