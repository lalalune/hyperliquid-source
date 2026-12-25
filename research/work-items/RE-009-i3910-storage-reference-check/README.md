# RE-009 #3910 · What the operands of storage windows name

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, read as data and
never run. Addresses are ELF virtual addresses.

Question: the registry counts all first-party storage windows as raw-equal, but for 71 of them
[RE-009-node115-agy-storage-relocation-fields](../RE-009-node115-agy-storage-relocation-fields/README.md) filled the
relocation fields from #115. That audit shows a destination is a function start or lies in the right section. It does
not show that it is what our compiled code refers to. Here both sides are compared, field by field.

## Result

139 windows (112,275 B, 3,157 fields) were rebuilt and compared, all 71 among them. The reference is equal in
2,730 fields, and in every field of 51 windows (21,347 B). Eight more windows (184 B) have no field to compare.
[differences.tsv](differences.tsv) lists the 276 fields that differ; the other 151 name writable statics, whose content
is not comparable.

| Class | Fields | Meaning |
|---|---:|---|
| code | 1,232 | same function size and bytes, and its callees agree as well |
| data, table | 391 | same constant; pointer words and relative tables compared by what they lead to |
| symbol | 973 | same import, jemalloc entry point or registered librocksdb function |
| location | 134 | panic `Location` with the same file, line and column |
| position | 18 | panic `Location` of a harness file; the table gives the original file and line |
| cell | 151 | writable static, only its section is compared |
| callees | 12 | same function bytes, a callee differs |
| other | 246 | the harness has something else than #115, mostly a stand-in for a first-party callee |

No credit is taken away here. The table is the work list for the linked `identity` claim: a window is done when its
harness calls the reconstructed callee and no line is left.

## Corrections

- **0x16940b0, the archive reader error text.** The registered source (`logic-3`) had two variants swapped and the text
  `More than {} archived blocks requested`; its code bytes are the same, only the operands show it. The production enum
  in [async_reader.rs](../../../src/node115-db/archive-block/async_reader.rs) has the right order and texts, but it
  printed the `Join` error with `{}`. #115 passes 0x1695cd0 (12 B), which jumps to 0x14566a0, `Debug` of
  `anyhow::Error` (`{}`, then `\n\nCaused by:` 0x45b691). The production code now uses `{:?}`, so the causes are part of
  the text. With it all 16 fields are equal, and [error-display.bin](error-display.bin), compiled from that source, is
  the registered source of the window. Each operand is one of the values derived from the compiled referent; where #115
  has equal copies of a function (5 fields), the operand of #115 chooses the copy.
- **0x5a2ee00** (61 B) is not storage. It was filed as a twin of 0x1692bf0, but it calls 0x15b8aa0 (`Display` of
  `&Ipv4Addr`) and its only user is 0x5aa86a0 (text `Validator and IP mismatch: {} {} != {}`,
  [RE-008-i3911-consensus-error-display](../RE-008-i3911-consensus-error-display/README.md)). The owner is now consensus.

- **Snapshot node.** The conversion harnesses of 0x22b6070 and 0x22b6220 had a node of plain words, whose drop has 195 B;
  the one of #115 (0x230af10) has 297 B. With the node of
  [raw-equal-wave3](../RE-009-node115-storage-4of4-dec24-raw-equal-wave3/README.md) (three byte vectors and the children)
  their code is unchanged, and every reference of 0x22b6220 and of the node drops 0x230af10, 0x277fc00, 0x2ee7a10 and
  0x3d8fc80 is equal. In 0x22b6070 one is left, `do_reserve_and_handle` (142 B in #115, 117 B here).
- **Checkpoint writer.** [RE-009-i3910-storage-checkpoint-group](../RE-009-i3910-storage-checkpoint-group/README.md)
  builds it with the callees it had stand-ins for. 22 of the records come from there now: in 0x1505a50, 0x16961b0,
  0x1696b10, 0x1698c00, 0x44699c0 every reference is equal, and in 0x1692ca0, 0x1692ff0, 0x1696780, 0x38b3830, 0x57c4420
  and 0x5a007c0 all but the writable statics. The scan and restore functions 0x4468e30, 0x25d3f20, 0x59ffa30 and
  0x44681e0 went from 57, 69, 72 and 82 equal fields to 70, 77, 80 and 104.
- **0x422ebf0** is recorded from [RE-009-i3910-storage-reference-fixes](../RE-009-i3910-storage-reference-fixes/README.md),
  which has the text of #115 (`serde_json::from_str: {}: {}`, 0x434554). One field is left, the drop of `io::Error`.

- **13 windows that had no harness record.** Built from the packets that registered them, unchanged and with their
  recorded locks:

| Windows | Harness | Differing fields |
|---|---|---|
| 0x1fba100 | [RE-008-alt-state-type-decoders](../RE-008-alt-state-type-decoders/README.md), `misc --features snapshot` | 2: one callee |
| 0x2ddea30, 0x51b2d90, 0x5b0a510, 0x5b0d4b0, 0x5b27940 | [dec24-route-release](../RE-009-i3910-storage-dec24-route-release/README.md) | 1, 3, 5, 3, 3 |
| 0x25eaba0, 0x3d525a0, 0x57d0ec0 | [abci-debug-byte-matches](../RE-009-node115-storage-abci-debug-byte-matches/README.md) | 2 each: one callee, 9 B in #115, 267 B here |
| 0x27731f0 | [abci-byte-matches](../RE-009-node115-storage-abci-byte-matches/README.md) | none |
| 0x3d4bb90, 0x3d4be10, 0x3d4c090 | `folds` of [raw-equal-wave5](../RE-009-node115-storage-4of4-dec24-raw-equal-wave5/README.md) | 1 each: `par_extend` of rayon |

  The five route releases have the same code, and so have the three folds: the harness does not say which window is
  which. In the route releases the writer drop differs in all but 0x2ddea30: #115 calls a form of 360 B, the harness has
  the one of 163 B. Each fold is recorded from the lane that wave5 assigns to it.

Differences that are errors of a harness, not only stand-ins:

- 0x38dc850 and 0x3916360 use a const-hex whose `encode_inner` has 171 B; #115 has the 387-byte one of
  const-hex 1.14.0 (0x4592490).
- 0x5b57860 +0x150 calls 0x5828a30 (1,355 B). That function is matched now, with 20 of 29 references equal: nine are
  stand-ins, among them the callee 0x51eb190 (1,625 B), which is not matched.

## Not covered

- 7 storage windows. The recorded lock files of the harnesses of 0x232e7d0, 0x38c2e00, 0x3c29090, 0x3c29210 and
  0x3c29370 name crates that are neither vendored nor cached here. The harness of 0x3d4c310 needs base64 and that of
  0x3d4c440 a crate of version 43.0.0, which are not cached either.
- `code` compares callees recursively with [deep.py](../RE-009-node115-storage-4of4-dec24-raw-equal-wave3/deep.py).
  verify.py checks the callee's own bytes again, but takes the result for the callees of the callee from the record.

## Reproduce

```sh
python3 -B research/work-items/RE-009-i3910-storage-reference-check/verify.py --self-test
```

It reads every destination from #115 again, recomputes the classes and refuses 11 damaged records.
[records.json](records.json) and, for the 13 windows added later, [added.json](added.json) name the harness of each window;
the byte-window registry pins the first. A record of a later harness replaces it when it has more
equal fields: 0x422ebf0 from [later.json](later.json), 22 from the checkpoint group. `verify.py --record NAME=FOLDER`
compares the objects of
a new build. The harnesses are those of the packets that registered the windows, built offline with rustc 1.95.0 and
their own `build.sh`, manifest or `verify.py`; `snapshot-drops` is the harness of raw-equal-wave3. Two things differed from their recipes: several harness lock files no longer
satisfied `--locked` on main 6f79356643, because commit 585dbfbc23 vendored shlex 1.3.0 and `cc` gained that edge, so they were
built with the updated lock in a scratch copy; and crates that only the registry cache had were patched to the vendored
copies in this repository, or to cached packages of the same version. The `symbol` rule accepts the allocator stubs
some harnesses use (`_rjem_*`, `malloc`, `sdallocx`) when #115 calls that jemalloc entry point.

[offline.log](offline.log) has the check, and the message test of
[RE-009-node115-archive-joins](../RE-009-node115-archive-joins/README.md) with and without the `{:?}` change.
