# RE-009 #3910 · What the operands of storage windows name

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, read as data and
never run. Addresses are ELF virtual addresses.

Question: the registry counts all first-party storage windows as raw-equal, but for 71 of them
[RE-009-node115-agy-storage-relocation-fields](../RE-009-node115-agy-storage-relocation-fields/README.md) filled the
relocation fields from #115. That audit shows a destination is a function start or lies in the right section. It does
not show that it is what our compiled code refers to. Here both sides are compared, field by field.

## Result

97 windows (89,314 B, 2,555 fields) were rebuilt and compared, 63 of the 71 among them. The reference is equal in
2,043 fields, and in every field of 22 windows (4,142 B). [differences.tsv](differences.tsv) lists the 361 fields that
differ; the other 151 name writable statics, whose content is not comparable.

| Class | Fields | Meaning |
|---|---:|---|
| code | 816 | same function size and bytes, and its callees agree as well |
| data, table | 330 | same constant; pointer words and relative tables compared by what they lead to |
| symbol | 787 | same import, jemalloc entry point or registered librocksdb function |
| location | 110 | panic `Location` with the same file, line and column |
| position | 37 | panic `Location` of a harness file; the table gives the original file and line |
| cell | 151 | writable static, only its section is compared |
| callees | 11 | same function bytes, a callee differs |
| other | 313 | the harness has something else than #115, mostly a stand-in for a first-party callee |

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

Differences that are errors of a harness, not only stand-ins:

- 0x1696b10 +0x24 and 0x1692ca0 +0x1e9 pass a constant to the empty-file helper 0x1505a50; #115 passes the caller
  `Location` `base/src/fu.rs:256:23` (0x63fc108).
- 0x5a007c0 +0x2bf has the text `db_home contains db_bundle {}`; #115 has `db_home contains db_bundle in path: {}`
  (0x44dbf5), as the production code does.
- 0x422ebf0 +0x33 has the text of its twin 0x422f670; #115 has `serde_json::from_str: {}: {}` (0x434554).
- 0x38dc850 and 0x3916360 use a const-hex whose `encode_inner` has 171 B; #115 has the 387-byte one of
  const-hex 1.14.0 (0x4592490).
- 0x5b57860 +0x150 calls 0x5828a30 (1,355 B); its rebuild landed later (RE-009-i3910-storage-dec24-block-write).

## Not covered

- 8 windows with operands filled from #115, for which no harness was built here: 0x1fba100, 0x25eaba0, 0x3d525a0,
  0x51b2d90, 0x57d0ec0, 0x5b0a510, 0x5b0d4b0 and 0x5b27940. Nothing is said about them.
- 40 further storage windows whose operands earlier packets placed without reading them in #115, or that have none.
- `code` compares callees recursively with [deep.py](../RE-009-node115-storage-4of4-dec24-raw-equal-wave3/deep.py).
  verify.py checks the callee's own bytes again, but takes the result for the callees of the callee from the record.

## Reproduce

```sh
python3 -B research/work-items/RE-009-i3910-storage-reference-check/verify.py --self-test
```

It reads every destination from #115 again, recomputes the classes and refuses 11 damaged records.
[records.json](records.json) names the harness of each window; `verify.py --record NAME=FOLDER` compares the objects of
a new build. The harnesses are those of the packets that registered the windows, built offline with rustc 1.95.0 and
their own `build.sh`, manifest or `verify.py`. Two things differed from their recipes: several harness lock files no longer
satisfied `--locked` on main 6f79356643, because commit 585dbfbc23 vendored shlex 1.3.0 and `cc` gained that edge, so they were
built with the updated lock in a scratch copy; and crates that only the registry cache had were patched to the vendored
copies in this repository, or to cached packages of the same version. The `symbol` rule accepts the allocator stubs
some harnesses use (`_rjem_*`, `malloc`, `sdallocx`) when #115 calls that jemalloc entry point.

[offline.log](offline.log) has the check, and the message test of
[RE-009-node115-archive-joins](../RE-009-node115-archive-joins/README.md) with and without the `{:?}` change.
