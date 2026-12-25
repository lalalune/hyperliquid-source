# RE-009 #3923 · ABCI checkpoint fields for priority, Bole and miscellaneous state

Can first-party Rust records account for the remaining `pt`, `blp` and
`msc` field writers in the large ABCI checkpoint callers?

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference checkout `7f21f18d2f99514a8d8d5c84635931ecb883bada`. All addresses are
ELF virtual addresses. The evidence covers four complete functions. No
component-wide gate is requested.

## Observations

Each row is an entire `.text` range in `.eh_frame` and the unwind index.
The last two columns count equal bytes before and after excluding the
object's relocation fields. The end address is exclusive.

| Field | Start | End | Raw | Fixed |
|---|---|---|---:|---:|
| pt | 0x2ce7b40 | 0x2ce80e2 | 1,264/1,442 | 1,262/1,262 |
| pt | 0x5676590 | 0x5676b32 | 1,285/1,442 | 1,262/1,262 |
| blp | 0x5674790 | 0x5674eee | 1,711/1,886 | 1,670/1,670 |
| msc | 0x5677a50 | 0x5677e22 | 894/978 | 874/874 |
| All four | | | 5,154/5,748 | 5,068/5,068 |

These caller sites load the indicated field address into `rdx`. The
checker decodes the caller FDEs and saves the bytes through each call.

| Caller | Call | Argument | Destination |
|---|---|---|---|
| 0x2c6bee0 | 0x2c6c711 | r14+0x3858 | 0x2ce7b40 |
| 0x5480950 | 0x5480c48 | r15+0x670 | 0x5674790 |
| 0x5480950 | 0x5480d3a | r15+0xa38 | 0x5677a50 |
| 0x5480950 | 0x54815a3 | r15+0x3858 | 0x5676590 |
| 0x5481900 | 0x5481bf8 | r15+0x670 | 0x5674790 |
| 0x5481900 | 0x5481cea | r15+0x15a8 | 0x5677a50 |
| 0x5481900 | 0x5482553 | r15+0x43c8 | 0x5676590 |

The serializer at `rsi` selects named keys with its byte at +11. Named
and compact paths write map and array lengths respectively. The hidden
result at `rdi` takes the propagated error or a success discriminant of
`0x8000000000000004`. The record offsets below are relative to the
argument passed in `rdx`.

* Both `pt` bodies write five fields. `gpa` at +136 tests a vector niche
  (2^63) for nil, otherwise forwarding `GossipPriorityGasAuctions`.
  `gpc` has one key `gm` at +160. `pgp` passes +64 to `collect_seq` at
  0x22283f0 or 0x5290590. `prp` names `PriorityRateDelayParams` with six
  keys. `d D r` use doubles at +32, +40, +48, `b` tests +0 before reading
  +8, `a` reads +56 and `A` passes +16/+24 to the optional field method.
  `mdb` takes the word at +168. These copies call the RMP f64 writer
  directly at 0x25e85a0 or 0x4e380c0. The [other priority writer](../RE-009-i3923-abci-priority-tracker-field/)
  uses a serializer method and has 1,437 bytes.
* `msc` writes seven fields. `apw` reads +32, `ape tse` read +56/+57 and
  OR their values with 0xc2 before marker conversion. `mts nts` take +40/+48,
  `uts` delegates +0 to 0x5679bf0 and `scri` passes the byte at +58 to
  0x56783a0. The reserve and marker paths retain allocation failure edges.
* `blp` writes 22 fields. `dp du o os` read +0x148 through +0x14b. The
  first three inline marker conversion and capacity checks. `os` calls
  0x52eff10. `pmmt pmmu` take +0x110/+0x118, `e` takes +0x14c and
  `pmv pma` take +0x120/+0x128. `r` passes +0x58. `p n` pass doubles at
  +0x130/+0x138 and `b` passes +0. `bog pmdl pml uobc ubgl ubul` pass
  +0xa8, +0xb8, +0xc8, +0xf8, +0xd8 and +0xe8. `bwo mbs u` pass
  +0x14d, +0x140 and +0x88. In particular the user counter precedes both
  user limits on the wire. The key literals `pmv r b uobc u` are folded
  into the called field methods, as is `uts` in the miscellaneous record.

## Implementation and checks

The [probe](probe/app/src/main.rs) adapts the repository's MIT
[f64 workspace](../RE-009-node115-abci-rmp-f64-serialize-field/probe/),
[priority](../RE-009-i3923-abci-priority-tracker-field/priority.rs),
[paid rows](../RE-009-i3923-abci-priority-paid-sequence/paid.rs),
[msc](../RE-009-i3923-abci-msc-field/misc.rs) and
[L1Map](../RE-009-node115-abci-rmp-l1map-quote-token-status-serialize-field/probe/app/src/main.rs)
witnesses. The [state readers](../RE-008-fam-a-order-decoders/state/l/src/)
and [compact pool slot](../RE-009-i11359-compact-locus-blp/) motivated
the inferred type names and nested representations. The wire order,
field offsets and error paths specialize the generic `rmp_serde` methods
for these first-party records. The surrounding outer records, additional
keys and projections provide compiler context. No whole checkpoint type
or actual filesystem writer is claimed.

The probe uses unchanged published rmp 0.8.14 and rmp-serde 1.3.0.
Transparent duration and amount wrappers and the two bucket types live
in `fu`. In the initial pool experiment the compiler passed the two
BucketLimits words separately and retained a dynamic key for the counter.
The resulting 1,926-byte method missed the native 1,886-byte extent.
Moving the bucket types to `fu` and separating the user-record counter
with a transparent wrapper reproduced borrowed limits and the constant
`uobc` method. Two additional serialization entry points keep the `r` and
`b` children out of line. The earlier inlined variants were 764 and 522
bytes respectively, compared with the final 92 bytes each.

[check_fields.py](check_fields.py) authenticates the target and compares
two independent release builds. The normalized FDE census gives exactly
the starts in the table. [bodies.bin](bodies.bin) contains the three
unplaced compiler STT_FUNC bodies, sharing one priority body across two
placements. [records.json](records.json) retains target bytes, object
relocations, raw differences, helper bodies and comparisons, callers,
unwind records, changed-source controls and input hashes.

* The only masks are 55 PC32 data and 115 PLT32 call slots, all four bytes
  with addend −4. The decoded external operands must exhaust exactly these
  positions. Every literal is read independently from compiler object data,
  including merged strings, and checked against native `.rodata`. Direct
  calls must reach the observed helper for the source role.
* Each 24-byte CIE agrees raw. Both builds' 76-byte FDEs agree after
  placing the CIE distance and the function PC. Object-local CIE distances
  can vary. These four functions have no LSDA.
* Of 40 distinct direct destinations, 29 match the corresponding compiler
  helpers outside their own recorded relocations, including all 15 delegated
  field destinations. For the six constant keys the checker also checks
  the child literal, string writer and value destination. The unmatched
  11 include the two paid sequences and two auction methods. The low
  f64 helper has equal length but differs outside relocation fields.
  [offline.log](offline.log) lists every comparison. The entry comparisons
  do not establish transitive helper identity.
* Flipping each fixed byte separately fails comparison. Flipping a
  displacement bit in each slot survives masking and changes the decoded
  destination. Short and long bodies fail. Replacing `mdb scri pma` with
  `bad flag amt` passes the masked comparison but violates the literal
  bindings. Requiring `A` and replacing `ape dp` with words changes the
  three extents to 1,426, 804 and 1,715. [Rust cases](probe/app/src/cases.rs)
  check layouts, both wire modes, nil versus present zero, signed and
  unsigned boundaries, marker bytes and write failures on short buffers.

## Reproduce

Run from the repository root on Linux x86-64 with [these versions](versions.log)
and the locked Cargo dependencies cached. The script uses offline Cargo,
one job, `-Csave-temps`, release optimization level 3, ThinLTO, 16 codegen
units and overflow checks. Only the authored test harness runs. No captured
executable runs. Use a fresh output directory.

```sh
p=research/work-items/RE-009-node115-abci-checkpoint-fields
python3 -B "$p/rebuild.py" work/abci-checkpoint-fields
python3 -B "$p/check_fields.py" work/abci-checkpoint-fields >work/abci-checkpoint-fields.log
cmp "$p/offline.log" work/abci-checkpoint-fields.log
python3 -B tests/test_abci_checkpoint_fields_115.py -v
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The first capture used `--save` to emit the records, binary and
[registry shard](../../byte-windows/abci-checkpoint-fields.json).
[test.log](test.log) records the four Rust and four Python results.
The dead-field warning on `Paid.1` reflects opaque storage. The paid map
index, the backstop index and some nested value layouts remain witnesses.
Business names, time semantics, runtime acceptance and whole-ELF identity
remain open. The next question is whether a typed paid-row iterator
reproduces both sequence arms and their value callees at 0x5290590.
