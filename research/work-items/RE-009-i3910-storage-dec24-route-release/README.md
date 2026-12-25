# RE-009 #3910 · Blind relocation placement of the route release 0x2ddea30

- Component: `storage`.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Parsed, never run.
- Toolchain: rustc 1.95.0, thin LTO, overflow checks, x86-64 Linux. Nothing built is run.
- Claim: observation. No registry row and no gate changes.

## Question and result

The registry holds 0x2ddea30 (153 B) as a copy of 0x5b0d4b0 with four other callee fields. What are they, and does our
code name the same functions? Compiled with the production types of [node115-base](../../../src/node115-base), all 153
bytes equal #115 after placement ([records.json](records.json), [placed.bin](placed.bin)).

| Field | Destination | Rule | Basis outside the window |
| --- | --- | --- | --- |
| +0x18, +0x8f, +0x95 | `sdallocx`, `_Unwind_Resume`, `panic_in_cleanup` | `content` | import, PLT entry, compiler library |
| +0x2c | 0x1697b60, release of the shared database | `unanimous` | the same call in 0x2ddc850 |
| +0x3c, +0x70 | 0x2df9c40, drop of `DailyLiner` | `unanimous` | code of the compiled drop, and the same calls in 0x2ddc850 |
| +0x55, +0x87 | 0x247e4e0, drop of the pending rows | `near` | nearest of three functions with the code of the compiled drop |

0x2ddc850 is the same release over 48-byte rows. The harness compiles both instances.

So 0x2df9c40 (163 B, registered from a stand-in struct) is `drop_in_place::<DailyLiner>`: the optional `RecordWriter` at
+0x48, the directory, then the `Registration`. The production declaration in
[daily_liner.rs](../../../src/node115-base/src/daily_liner.rs) compiles to its code without change. The
writer drop that 0x5b0d4b0 calls, 0x5b1f1c0 (360 B), is another form of it and is not rebuilt here.

## Limits

- The row type is an input. The window does not show the row size: with 48-byte rows its code is the same, and the tree
  fields would be placed at 0x2471a30, which #115 contradicts. The size was known from the callee before the build.
- `near` is a heuristic that assumes one copy per codegen unit.
- The database behind the `Arc` is a stand-in. Only its release being called through the GOT is modelled, so nothing is
  said about the code of 0x1697b60. The names of the three writer states and the row element types are invented.
- `RecordWriter`'s own drop (0x2df6940, 213 B) does not come out equal in this harness; it is matched in
  [RE-009-node115-abci-writer-replacement](../RE-009-node115-abci-writer-replacement/README.md).
- With 1 or 8 codegen units for the route crate the drop of the 72-byte rows differs in instruction order.

## Registry

The row is in the shared shard `exact-copies-differing-callees.json`, which this packet does not edit.
[proposed-window.json](proposed-window.json) is the replacement.

## Reproduce

    p=research/work-items/RE-009-i3910-storage-dec24-route-release
    python3 -B $p/verify.py --self-test             # seconds, no compiler
    python3 -B $p/verify.py --rebuild --self-test   # the harness twice with an empty CARGO_HOME, under a minute
    python3 -m unittest tests/test_storage_i3910_dec24_route_release_115.py

[offline.log](offline.log) is the output of the second command. The method and the rules are those of
[raw-equal-wave3](../RE-009-node115-storage-4of4-dec24-raw-equal-wave3/README.md).
