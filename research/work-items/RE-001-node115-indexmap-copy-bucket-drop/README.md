# RE-001-node115-indexmap-copy-bucket-drop

Issue #3920 (dex-registry part p02 list). One #115 window, attributed to foundation with dependency rust-core
(compiler drop glue over indexmap 2.7.1 / hashbrown 0.15.2), not first-party dex-registry credit.

## Window

| Window | Bytes | Result |
|---|---:|---|
| 0x4e4f120..0x4e4f1de | 190 | relocation-qualified match: 162 raw-equal bytes, 28 relocation-field bytes |

## Observations (from the binary)

- 0x4e4f120 frees the indices table of an `IndexMap` (bucket mask at +0x20, control pointer at +0x18; hashbrown 0.15.2
  panic locations raw/mod.rs:2489:9 and 169:43) and then the entries `Vec` with `imul rsi, rax, 0xe8`: 232-byte buckets
  with no per-element drop.
- Its five call sites sit in three functions (0x4ed3810, 0x4ed5e50, 0x4ee33b0). 0x4ed5e50 is a sequence-of-pairs map
  visitor that reports "duplicate key" through `rmp_serde::decode::Error::custom` and inserts through
  `IndexMap::insert_full` 0x4eebf60.

## Inference and unknowns

- The key and value types are **not identified**. Hash (8) + key + value = 232 bytes, all trivially droppable. The rebuild
  uses a stand-in `SeqMap<u64, Row232>` (`Row232` = `[u64; 27]`); drop glue for trivially droppable buckets depends only
  on the bucket size, so the label says "K and V not identified".
- The bytes need hashbrown 0.15.2 with its `allocator-api2` feature (zero-size check in `Global::deallocate`) and overflow
  checks, as in the RE-010 harness. Built inside that harness the body matches; in a minimal crate the same glue comes out
  with `mov rbx, rdi` hoisted to the entry (178 B), so the surrounding crate context matters.

## Method

`probe/base.json` names the RE-010 harness to copy and two disclosed edits (the stand-in type and one `use_it` call).
`verify.py` copies it to a temporary directory, makes the `[patch.crates-io]` paths absolute, builds with
`cargo +1.95.0 build --release --locked` and `-C save-temps`, and compares the post-ThinLTO object body with the FDE
extent. No target bytes go into the build; relocation fields are masked and checked against #115 operands.

Negative control: `-C overflow-checks=off` gives an 89-byte body that does not qualify.

## Reproduce

    python3 verify.py             # committed bodies, relocation fields, single-byte controls
    python3 verify.py --rebuild   # rebuild (about 2 minutes) and require identical bodies

`offline.log` holds the outputs of both.

## Not solved here (same part list)

0x4e4efb0 (drop glue of `IndexMap` from `User` to `Vec` of `SubAccount`) and 0x4e4f1e0 (same with `ExtraAgent`), 358 B
each, named from their cleanup callees 0x4e4f4a0 / 0x4e4f590. Built in the RE-010 harness they come out at 357 B: the
inner `Vec` pointer is reloaded after the element loop, where #115 keeps it in a stack slot. In a minimal crate the loop
matches but `mov rbx, rdi` is hoisted (351-352 B, the same shape as the registered copies at 0x187e7e0).
