# RE-008 · #3926 · Measured read of the home validator's index (0x2a4fc50)

- Component: consensus. Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Question: what source compiles to the lock-measured read at `node/src/consensus/server.rs` 221:30?
- Claim status: observation for bytes, destinations and data; inference for names and source shape. No gate is
  requested.

## Findings

The whole #115 FDE is equal outside relocation fields, and equal in full after S + A - P.

| Function | Bytes | Raw equal | Relocations |
|---|---:|---:|---:|
| 0x2a4fc50, read the home validator's index | 1,743 | 1,547 | 49 |

- Under a shared lock, the function looks up a 20-byte address and returns a `u32`. If the address is missing it panics
  with "Home validator is inactive. May not have enough stake to be in active set."
- The map at lock + 0x6b0 is either a sorted ring of 24-byte pairs, searched by 0x57f8e00, or a B-tree, searched by
  0x4d38140. A ring index is checked against the length again, and a miss gives the same panic.
- The timing around it is the profiled read lock already matched in the
  [read callbacks packet](../RE-011-i3922-read-callbacks/README.md), with the same offsets. Only the closure is new.

## What decided it

| Change to the model | Effect |
|---|---|
| lookup called directly, one call level fewer | 2,147 bytes: `search_tree` is imported and inlined twice |
| another user of the map in the same codegen unit | about 2,130 bytes, for the same reason |
| call site copied once, not borrowed again | 1,725 bytes |
| 4 or 8 codegen units instead of 16 | 1,461 bytes |

The first and third rows are controls in the verifier. The others are trials from the search.

## Limits

- The search, sampling and reporting bodies are not compared here. Only their arguments and addresses are.
- The extra call level explains the two calls to `search_tree`, but the bytes do not show which functions form it.
- The meaning of the seven reporting modes is open.
- Unwind tables are not compared or registered.

## Reproduce from the repository root

Needs rustc 1.95.0, cargo, pyelftools and the vendored crates. No registry, network or captured execution.

```bash
P=research/work-items/RE-008-node115-c3926-home-validator-read
(cd "$P" && sha256sum -c MANIFEST.sha256)
python3 -B "$P/verify.py"
```

[validation.txt](validation.txt) is its output: two independent builds, 1,743 one-bit corruptions, five constants, the
panic message and five source edits that must not match. [Source](source/server.rs), [comparison](records.json),
[unlinked body](rebuilt.hex).
