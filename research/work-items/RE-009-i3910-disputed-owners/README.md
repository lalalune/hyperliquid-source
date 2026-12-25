# RE-009 #3910: owner of 16 windows registered as storage (4,419 B)

- Component: `storage` (scope `db/*`), gaps SCOPE-2, SCOPE-3, SCOPE-4 and CALL-10 of the storage review.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Parsed and disassembled, never run.
- Claim: evidence for an owner of each window, and a proposal. This packet changes no registry row, count or gate.
- Follow-up: 15 of the 16 moves were applied on 2026-12-25, the three rmp ones first in another change. `0x2ddea30` stays under
  storage: a newer change describes it as the drop of a loaded EVM storage table, so its owner is open. The moves are recorded in
  `RE-001-node115-function-owners/moved-windows.tsv`. No gate changed. The four file and shell helpers have no first-party panic
  Location of their own; their owner rests on their callers and place in the base run.

## Result

| Windows | Bytes | Registered | Proposed owner | Confidence |
| --- | ---: | --- | --- | --- |
| `0x15024a0` `0x15028f0` `0x1505a50` `0x1535fd0` | 3,104 | storage | `foundation` | high |
| `0x3ef3790` `0x3ef37b0` `0x430a290` `0x430a2b0` `0x4671620` `0x4671640` | 138 | storage | `abci` | high |
| `0x14ceaa0` `0x14ceac0` | 46 | storage | `abci` | medium |
| `0x2ddea30` | 153 | storage | `node-runtime` | medium |
| `0x25eaba0` `0x3d525a0` `0x57d0ec0` | 978 | storage | `foundation`, dependency `vendored-crates` (rmp) | high |

[proposed-registry.json](proposed-registry.json) has the edit for each window. Applied, the 145 storage windows become 129, and
the bytes 115,773 become 111,354. No window gains or loses a byte match.

## Observations

All of these are recomputed from the ELF by `verify.py` and stored in [evidence.json](evidence.json).

**File and shell helpers.**

- The four lie in the run `0x14c2a40..0x15ed290`, where every first-party Location is in `base/src`. 21 functions cite a
  `db/src` file, and none is in the run.
- `0x1535fd0` is called by `0x1561970`, which is in the run and cites `base/src/shell.rs:55`. It is also called by `0x1502da0`
  and `0x1505f90`, in the run.
- `0x1505a50` is called by `0x2b27960` and `0x2b2b3f0`, whose only first-party Locations are `base/src/fu.rs:252` and `:256`.
- `0x15024a0` has 35 callers, six of them in the run: `0x1505a50` and five typed file writers.
- `0x15028f0` has one caller, `0x44681e0`, which cites `db/src/db_home.rs`. Its literals `-R`, `-al` and `cp`
  (`0x465a05..0x465a0c`) are packed between those of `0x1500e50` (`wc`, `-l`) and `0x1502da0` (`mv`), `0x1502f90` (`tmp`)
  and `0x1505de0` (`copy_file`). This is also the order of those functions. One literal in between, `zip_inner_retry` at
  `0x4659f6`, is used only from `0x4d98f80`, a node function outside the run.

**Empty branch.** The four constructor and visitor pairs have no direct caller. They are used only through seven zero-size
descriptors. Every reader of a descriptor is a state-root visitor, and the user chains reach the two `Exchange` root launchers
`0x2b7f5b0` and `0x54423c0`, the `abci_hash` bodies and functions that cite `l1/src/abci/abci_hash.rs`. No chain ends in a function
that cites `db/src`.

**Route drop.** `0x2ddea30` has one caller, `0x2df9560`, one of four equal copies of the drop of a 0x26b0-byte context. At offset
106 the four copies call `0x2a9e050`, `0x2c8b100`, `0x2ddea30` and `0x5a41be0`. Those bodies are equal outside operands. 31
functions share the body.

**Debug bodies.** [harness](harness) compiles `Debug` of `rmp_serde::encode::Error` (rmp-serde 1.3.0) with rustc 1.95.0. The enum
and the derive come from the published rmp crate; the harness defines no enum. The result, in [compiled.json](compiled.json):

| Function | #115 | Bytes outside operands | Operands that agree |
| --- | --- | ---: | ---: |
| `<&rmp::encode::ValueWriteError as Debug>::fmt`, 326 B | the three windows | 274 of 274 | 12 of 13 |
| `<rmp_serde::encode::Error as Debug>::fmt`, 796 B | all seven callers | 640 of 640 | 35 of 39 |

rmp 0.8.14 and 0.8.15 give the same bodies. Only these three functions load `InvalidMarkerWrite` or `InvalidDataWrite`. The operand
left open in the 326-byte body is the writer vtable at +0xe8; its contents were not compared.

## Inferences

- `db` depends on `base`, so a function that base code calls is not `db` code. This covers three of the four helpers. For
  `0x15028f0` the owner rests on its place in the code and in the literals, which both follow the base crate's own order.
- The empty-branch pairs implement a zero-width field of the state-root collector. The pair at `0x14ceaa0` was emitted inside the
  base run, so the segment rule of the [owner audit](../RE-009-i3910-storage-owner-audit/README.md) alone would say `foundation`. Its
  neighbours `0x14ce9e0` and `0x14ce9f0`, two leaf forwarders of the same collector, are registered `abci`; the proposal follows them.
- `0x2ddea30` follows the registry's practice for this drop. At the revision checked, 24 of the 31 equal bodies are
  `node-runtime`, 5 storage and 2 evm. That includes the three at the same call offset, and `0x2ddc850`, the other
  drop that the same caller uses. The four other storage copies are used by storage table groups and are not disputed here.
- The byte match alone does not name the rmp enum: an earlier harness got the same bytes from an invented `DbWriteError`. The name
  comes from the two strings, from having no other user, and from the seven callers being equal to rmp-serde's own error.

## Unknowns

- Which crate declares the type that `0x2ddea30` drops. It looks like a database table route, so a rule that follows the
  declaring crate rather than the user could keep it in storage.
- Which crate declares the state-root collector, and why one of its pairs is emitted in the base run.
- Which rmp version #115 uses. These functions do not differ between the two.
- The source names of the four file helpers. Their templates contain `fu_write_string_to_file_tmp` and `copy_dir_with_`.

## Applying the proposal

An isolated overlay of the checkout was used to try it; the shared files were not changed.

1. Append the 16 rows of `moved_windows` in the proposal to
   `research/work-items/RE-001-node115-function-owners/moved-windows.tsv`.
2. Edit the nine windows in `fp-storage.json`, `fp-storage-3910-dec24-shell-files.json` and `storage-a-tracker-name.json`.
3. For the seven exact copies run `search.py --place strict` and `--place differing` in
   `RE-001-node115-exact-copy-registration`. In the trial this gave the proposed owners by the rule `recorded-move`.
   Editing only the two shards would leave the old owner in `strict.json` and `differing.json`.
4. Regenerate the storage function inventory. In the trial it counts 129 functions, 111,354 bytes, 128 raw-equal and one
   equal only outside operands (`0x5828a30`).

260 tests that read the registry, the shards or the function totals were run with the edits. Those that then failed and pass
without them are `test_agy_storage_relocation_fields_115` (at least 142 storage windows), `test_storage_a_tracker_name_115` (its
`rebuild.py` writes `component="storage"`) and `test_function_owners_115` (the manifest line of `moved-windows.tsv`).
Step 3 also changes two files that the manifest of the exact-copy packet covers. That packet's test already fails for `0x1768680`.

If the pinned list of the owner audit is extended to all current windows, its segment rule gives `foundation` for `0x14ceaa0` and
`0x14ceac0`. They need a reviewed exception there, as the `node_artifacts` windows have.

## Reproduce

    P=research/work-items/RE-009-i3910-disputed-owners
    python3 -B $P/verify.py --controls                     # no compiler
    python3 -B $P/verify.py --controls --rebuild DIR       # also builds the harness twice in DIR, offline

The second form needs rmp 0.8.14 and 0.8.15, rmp-serde 1.3.0 and their dependencies in the Cargo cache. [offline.log](offline.log)
is its output. `verify.py` accepts the registry before and after the proposed edits.
