# RE-008: do the relocation fields of node #115's staking identity windows reach the destinations their records name, and are the functions they reach compared?

- Component ID: `staking` (issue #3928). The identity gate needs every compared window's relocation destinations
  checked; `tools/byte_progress.compare` masks relocation fields but never resolves where they point. This packet
  decodes every PC-relative field of every offset-aligned staking window from #115 bytes (every rel32 call or jump
  that leaves the window and every RIP-relative operand), checks the recorded ones against their records, and checks
  where every field, recorded or not, lands.
- Target: node #115 `artifacts/node/115/hl-node`, 105,896,032 bytes, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. `Image` (imported from
  [RE-008-node115-link-staking-second-write-exits/verify.py](../RE-008-node115-link-staking-second-write-exits/verify.py))
  checks size and digest and supplies the sections, FDE starts, `.rela.dyn`/`.rela.plt` slots and dynamic symbols.
- Reference commit: main `5cc8cf90ac940f135a9c4ce80e049184db697774` (2026-12-19 01:25Z). The registry index, its
  356 shards and inline rows (127,000 rows, 126,949 of them offset-aligned node115 windows), and every source and
  relocation file a staking row cites are read at that commit with `git cat-file`, so later registry edits do not
  change the audit. `records.json` pins the commit.
- Claim status: digests, raw differences, field values, destinations, FDE starts, GOT slot relocations, dynamic
  symbols, PLT stub slots and window extents at the commit are observations. The binary was not executed.
- Scope: all 780 rows with `component: staking`, `target: node115` at the commit. 775 offset-aligned rows
  (1,024,271 B) are audited, 16,641 PC-relative fields in all, by origin:
  - `relocation record`: 11,966 fields recorded by the 469 rows with relocation records;
  - `placed without record`: 3,482 decoded fields in 123 of those 469 rows that no record covers. Their source bytes
    already equal #115 (the placement or link step wrote them), so the raw-difference mask never sees them;
  - `raw-equal row`: 1,193 decoded fields of the 306 raw-equal rows without records.

  The 5 `extent-mismatch` rows have no shared mask and are not audited. Excluded: rebuilding any reconstruction, the
  contents of data destinations, and data windows.
- Correction (review of 4256faeeea): the first version read only the relocation records of record-bearing rows, so
  it audited 13,159 fields and 1,488 callees while claiming every field. The 3,482 fields placed without record were
  never checked. They are now decoded and checked. All of them pass, and the 37 uncovered callees are unchanged.

## Answer

No divergence. For all 775 offset-aligned staking rows:

- Target and source digests reproduce; the 469 rows with records differ from #115 only inside recorded 4-byte
  fields, and the 306 rows without records are raw-equal (check `digests`, `masks`).
- A linear sweep of every #115 extent decodes to the window end. Each of the 11,966 records starts at a decoded
  field. No decoded field without a record overlaps a recorded one, and every branch leaving a window is rel32
  (check `fields`).
- Each recorded field gives `S = P + value - addend` and `E = P + 4 + value`. All 1,288 recorded `destination` values
  equal one of them: 1,262 equal S and 26 equal E (check `destinations`).
- All 16,641 fields land where their kind requires (checks `entries`, `got`):

| Destination class | All fields | Placed without record |
|---|---:|---:|
| function entry (FDE start) by call, jmp, PC32 or PLT32 | 7,486 | 1,994 |
| `.got` slot with `R_X86_64_RELATIVE` to a function entry | 3,039 | 1,315 |
| `.got` slot with `R_X86_64_RELATIVE` to data | 31 | 0 |
| `.got` slot with `R_X86_64_GLOB_DAT` | 157 | 48 |
| PLT stub that jumps through a `R_X86_64_JUMP_SLOT` slot | 386 | 85 |
| `.rodata` | 2,622 | 12 |
| `.data.rel.ro` | 2,879 | 28 |
| `.data` | 41 | 0 |
| Total | 16,641 | 3,482 |

- The fields placed without record come from four source files: 3,200 from
  [RE-009-i3928-staking-relocations-wave2-115](../RE-009-i3928-staking-relocations-wave2-115/README.md)
  `placed.bin` (88 rows), 182 from `RE-008-alt-serializer-abi/linked.bin`, 83 from
  `RE-008-alt-serializer-reserve/linked.bin` and 17 from `RE-001-i3928-staking-serialize-relocations/placed.bin`.
  All 3,200 in the wave-2 rows are listed placements in that packet's `specs.json` at the commit.

- The 76 recorded symbols on imported slots equal the slot's dynamic symbol (version suffix ignored). 1,899 recorded
  symbols name local functions or data; #115 has no symbol table, so they are not checkable here.

The 10,525 function fields reach 2,014 distinct functions. 526 of them are reached only by fields placed without
record. At the commit, 1,977 of the 2,014 are fully covered by offset-aligned node115 windows of any component,
including all 526, and no callee is partly covered. **37 functions (162,870 B), reached by 67 fields, have no
window of any kind except four `extent-mismatch` rows:**

| Callee | FDE bytes | Fields | Staking windows that reach it | Note |
|---|---:|---:|---|---|
| 0x3d517e0 | 626 | 15 | 11, e.g. node115-dcopy-3672000, node115-staking-record-writers-42227f0 | rmp unsigned writer ([RE-005-node115-vault-address-derivation](../RE-005-node115-vault-address-derivation/README.md)) |
| 0x302a740 | 1,902 | 4 | alt-state-type-31db850 | |
| 0x3be6f50 | 684 | 4 | 4, e.g. node115-staking-change-delegation-3c34fd0, node115-staking-end-block-3c3f780 | history lookup ([RE-010-node115-registration-profile-flag](../RE-010-node115-registration-profile-flag/README.md)) |
| 0x3d904b0 | 574 | 4 | node115-staking-drain-collect-3d70460 | |
| 0x3009d40 | 275 | 3 | alt-state-type-30bf1b0 | |
| 0x1547530 | 5,747 | 2 | node115-staking-decay-staking-guard-422a630, node115-staking-stage-reward-guard-422c320 | through GOT slot 0x64e1010; observer record entry ([RE-008-request-rate-limiter-observer-115](../RE-008-request-rate-limiter-observer-115/README.md)) |
| 0x3cd9ee0 | 1,675 | 2 | node115-staking-propose-3c348b0, node115-staking-prune-3c33520 | |
| 0x3d9a220 | 1,239 | 2 | node115-staking-l1map-from-iter-drop200-72a-3bcc180, -72b-3bcc2e0 | |
| 0x4224b30 | 3,480 | 2 | node115-staking-current-stakes-4224130, node115-staking-stage-reward-guard-422c320 | on #3928's list |
| 0x5b2c380 | 1,239 | 2 | node115-dcopy-4d54d50, node115-dcopy-4d55220 | |
| 0x182ac30 | 21,490 | 1 | alt-state-type-19123b0 | extent-mismatch row node115-staking-cstaking-map-182ac30 |
| 0x1d793e0 | 25,145 | 1 | alt-state-type-1e91e20 | extent-mismatch row node115-staking-cstaking-json-map-1d793e0 |
| 0x2fb0a00 | 21,580 | 1 | alt-state-type-31db850 | extent-mismatch row node115-staking-cstaking-map-2fb0a00 |
| 0x4221ca0 | 668 | 1 | node115-staking-vote-3c33f10 | extent-mismatch row node115-staking-vote-locks-4221ca0 |
| 0x422abf0 | 5,936 | 1 | node115-staking-end-block-3c3f780 | reward distribution, on #3928's list |
| 0x3ef45b0 | 23,658 | 1 | alt-state-type-4004910 | |
| 0x48045b0 | 21,490 | 1 | alt-state-type-49e3700 | |
| 0x4146330 | 2,599 | 1 | node115-staking-delegations-writer-4223490 | |
| 0x3f3d430 | 1,902 | 1 | alt-state-type-4004910 | |
| 0x3cec4e0 | 1,799 | 1 | node115-fp-i3928-withdrawal-queue-drain-3c3b790 | |
| 0x3db33f0, 0x3dbedf0 | 1,643 each | 1 each | l1map-from-iter-drop200-72b-3bcc2e0, -72a-3bcc180 | |
| 0x5b7ece0, 0x5b931c0 | 1,643 each | 1 each | node115-dcopy-4d55220, node115-dcopy-4d54d50 | |
| 0x3ccfa20 | 1,543 | 1 | node115-staking-enqueue-36cb770 | |
| 0x3d5d540 | 1,384 | 1 | node115-staking-l1map-from-iter-addr-u64-64-3bcc5b0 | |
| 0x3689390 | 1,307 | 1 | node115-staking-expire-3c35fe0 | |
| 0x3c3b2b0 | 1,235 | 1 | node115-staking-batch-gate-3c3cfc0 | |
| 0x3daca10 | 1,223 | 1 | node115-staking-current-stakes-4224130 | |
| 0x3ce1720 | 1,059 | 1 | node115-staking-jailed-history-420bba0 | |
| 0x3d6e9d0 | 1,021 | 1 | node115-staking-expire-3c35fe0 | |
| 0x3dda220 | 910 | 1 | node115-staking-l1map-from-iter-addr-u64-80b-3bcc440 | |
| 0x41516c0, 0x41730d0 | 692 each | 1 each | node115-staking-record-writers-42264d0, -42261b0 | |
| 0x3be68f0 | 669 | 1 | node115-dcopy-420af50 | |
| 0x3d5dfb0 | 584 | 1 | node115-fp-i3928-withdrawal-queue-drain-3c3b790 | |
| 0x5aeafe0 | 271 | 1 | node115-dcopy-4d74af0 | |

`records.json` lists every field site of these callees (`callees_not_fully_covered`), the per-window counts
(`per_window`: start, size, fields, raw differences) and the class totals.

## Reproduce

```
python3 research/work-items/RE-008-node115-staking-window-destinations/verify.py                 # recompute, compare
python3 research/work-items/RE-008-node115-staking-window-destinations/verify.py --write         # rewrite records.json
python3 research/work-items/RE-008-node115-staking-window-destinations/verify.py --write --commit <sha>   # re-pin
```

About 10 s and 530 MB on the swarm box (Python 3.12.3, capstone 5.0.7). The clone must contain commit `5cc8cf90ac`.
`offline.log` holds two runs, the environment, and the same audit at the earlier main commit `aff8f536f3`
(801 staking rows then) and at the later main commit `d651bf0d8e` (786 rows, 16,680 fields, 2,021 callees, 32 with
no window). Both also pass.

## Controls

Each control mutates the #115 bytes or the loaded rows in memory; `verify.py` requires each to be rejected by the
check named for it, and every check to have a control.

| Control | Mutation | Rejected by |
|---|---|---|
| target_byte_flip_alt-state-type-1801a30 | flips one #115 byte at the row start | `digests` |
| relocation_record_dropped_alt-state-type-1801a30 | drops the first record whose source and #115 bytes differ | `masks` |
| relocation_record_offset_plus_1_alt-state-type-1801a30 | moves the first PLT32 record one byte forward | `fields` |
| recorded_destination_plus_1_node115-staking-epoch-bytes-1802e30 | first recorded destination + 1 | `destinations` |
| plt32_addend_plus_1_alt-state-type-1801a30 | first PLT32 addend + 1, so S lands one byte past the callee | `entries` |
| plt32_read_as_gotpcrel_alt-state-type-1801a30 | the same field read as GOTPCREL | `got` |
| got_symbol_renamed_node115-staking-cstaking-bytes-1830030 | first recorded GLOB_DAT symbol + `_x` | `got` |

## Limitations and next step

- The audit checks the census records and the #115 side. It does not rebuild the reconstructions, so it does not
  show that a local symbol in a rebuilt object (1,899 recorded) names the function at the #115 destination; an
  FDE start is a necessary condition only.
- For the 306 raw-equal rows and the 3,482 fields placed without record, the fields come from #115 bytes. That the
  rebuilt code would link to the same destinations rests on the placement and link packets ([RE-001-i3928-staking-relocations](../RE-001-i3928-staking-relocations/README.md),
  [RE-001-i3928-staking-serialize-relocations](../RE-001-i3928-staking-serialize-relocations/README.md),
  [RE-009-i3928-staking-relocations-wave2-115](../RE-009-i3928-staking-relocations-wave2-115/README.md),
  [RE-008-alt-serializer-abi](../RE-008-alt-serializer-abi/README.md),
  [RE-008-alt-serializer-reserve](../RE-008-alt-serializer-reserve/README.md)), which this packet does not
  re-derive.
- Data destinations (5,542 fields) are classed by section only; their bytes are not compared.
- Fields are found by a linear sweep of each window. A PC-relative field inside bytes the sweep decodes as part of
  another instruction would be missed. The sweep reaches every window end, and every record starts at a decoded
  field.
- Callee cover counts window extents at the commit. The covering windows of other components are not re-derived.
- The 5 `extent-mismatch` staking rows are not audited.
- Next step: match 0x3d517e0 (626 B), the rmp unsigned writer that 15 fields in 11 staking windows call; then
  0x3be6f50 (684 B, 4 windows) and 0x3d904b0 (574 B). 31 of the 37 callees are neither registered nor on #3928's
  Remaining work list.
