# RE-008 · #3926 · Consensus RPC store update task (0x4faf9c0)

- Component: consensus. Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Question: what source compiles to the task that keeps the consensus stores for the RPC up to date?
- Claim status: observation for bytes, destinations and data; inference for names and source shape. No gate is
  requested.

## Findings

The whole #115 FDE is equal outside relocation fields, and equal in full after S + A - P.

| Function | Bytes | Raw equal | Relocations |
|---|---:|---:|---:|
| 0x4faf9c0, poll of the update task | 1,537 | 1,316 | 56 |

The behavior was already known from the [update worker packet](../RE-008-i3926-rpc-update-worker/README.md), whose poll
model was 791 bytes and did not match. This packet adds the source shape:

- The task is one `async move` block at `node/src/consensus/rpc.rs` 108:60 with two nested receives: a metered one at
  `net_utils/src/channel.rs` 97:47 and tokio's at `sync/mpsc/unbounded.rs` 167:47. The metered receive lowers its
  length by one only if there was an item.
- If the ticker is due, it reads the lengths of both maps (112:71 and 113:97), forces a lazy static at 0x64f01c0, locks the
  log and adds the row `Rpc store size stats`.
- A message is a 48-byte enum: tag 0 is a hash with a boxed block of 376 bytes, tag 1 a hash with an `Arc`. It goes into
  the block map (172:22) or the transaction map (175:36).

## What decided it

| Change to the model | Effect |
|---|---|
| `match` in the task body, not in a method of the store | 1,592 bytes: the two maps are captured and dropped one by one |
| no two spare words in the metered receiver | 1,525 bytes: all fields of the future move |
| task returned as `impl Future` and boxed elsewhere | the lazy static is exported and read through the GOT |
| closure of the length helper small enough to inline | its unused capture is stored and passed; in #115 the register is not set |
| 8 or 16 codegen units instead of 4 | `Arc::drop_slow` is in another unit, so the tag is read again from the stack |

The first two rows are controls in the verifier. The others are trials from the search.

## Limits

- The clock, ticker, receive, timed locks, log and drop bodies are stand-ins. Only their arguments, layouts and addresses
  are compared. The maps' real types are open: only the 88 bytes from the lock to the statistics are known.
- The bytes do not determine the field order in the two `match` arms or the inline hint of the insert wrapper.
- What the lazy static holds is open. The task forces it and does not use the value.
- `others` in the model gives the stand-ins a second caller. In #115 the four lock helpers have one direct caller each,
  so why they were not inlined there is not explained.
- Unwind tables are not compared or registered.

## Reproduce from the repository root

Needs rustc 1.95.0, cargo, pyelftools and the vendored crates. No registry, network or captured execution.

```bash
P=research/work-items/RE-008-node115-c3926-rpc-store-task
(cd "$P" && sha256sum -c MANIFEST.sha256)
python3 -B "$P/verify.py"
```

[validation.txt](validation.txt) is its output: two independent builds, 1,537 one-bit corruptions, the three state tables
and five source edits that must not match. [Source](source/server.rs), [comparison](records.json),
[unlinked body](rebuilt.hex).
