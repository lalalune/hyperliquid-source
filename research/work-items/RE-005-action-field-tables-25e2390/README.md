# RE-005 #3912 · Reconcile Action writers with the dispatcher and field tables

Component `action-wire`, Linux x86-64 node #115, ELF virtual addresses.
The input `artifacts/node/115/hl-node` has SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The Rust inputs come from 9ec94ebe8c5074ae5235f28b9daeb4e90b301593.
The dispatcher evidence comes from 8ef6b64b6a. This is a static comparison.

## Evidence

All placements here are diagnostic predictions using the #115 ELF.
The [compiler comparison](../RE-005-i3912-action-compiler-windows/)
keeps the untouched Rust output and original relocation masks for
credit. This packet changes no registry entries or gates.

[fields.py](fields.py) reads R_X86_64_RELATIVE addends in .rela.dyn
whose slots in .data.rel.ro are followed by a length. It checks the
corresponding .rodata bytes and looks for consecutive 16-byte slices.
Each ordered sequence occurs more than once. To select copies we infer
that related tables share a 4 KiB page of **pointer slots**. Two anchors
use PC32 references already placed in the prior Rust sections. Vote has
yes and abstain, CancelByCloid has asset. Neither needs a new operand.
The pointed-to strings can lie on different pages. In particular
0x6432d58 selects ntli at 0x45a058, correcting the unsuccessful local
string search in the [writer comparison](../RE-005-action-writer-frames-2406120/).

| Complete FDE [start, end) | Selected slice run | Predicted fields | Equal bytes before → after |
| --- | --- | --- | --- |
| 0x2411e50–0x241213f | 0x642f0c0 | no | 747 → 751 |
| 0x2415ec0–0x2416089 | 0x642f2b0 | e, p, z, u, i | 437 → 457 |
| 0x25d4eb0–0x25d4fad | 0x6432d68 | Question | 249 → 253 |
| 0x25e2390–0x25e2570 | 0x6432af8 | cancels, f, two Marker calls | 470 → 480 |
| 0x25e2880–0x25e2add | 0x6432c48 | cloid, hex GOT slot | 598 → 605 |
| 0x25e2cf0–0x25e3071 | 0x6432ce8 | isCross, leverage | 890 → 897 |
| 0x25e4490–0x25e4811 | 0x6432d38 | isBuy, ntli | 888 → 895 |
| 0x25e5460–0x25e5698 | 0x6432908 | a, o | 562 → 568 |

For [two Content writers](../RE-005-action-content-25d4cb0/), use different evidence.
The +70 PC32 in [0x25d4db0,0x25d4eaa) moves from 246 to 250 equal bytes.
Search the lane for a RIP-relative LEA into RDX, a five-byte length
in ECX and a direct transfer with the optional register moves listed
in fields.py. Capstone 5.0.7 confirms instruction boundaries from FDE
starts. Three disjoint callers at 0x22a5d10, 0x23c41f0 and 0x25e1e80
all pass Token at 0x5f149e to 0x17d0760. This is a restricted instruction
pattern. A different Token reference using EDX for length at 0x2416be0
would give 0x5ed555. No claim about the semantics of 0x17d0760.

For [0x25d4fb0,0x25d50c0), 269 → 272 equal bytes, DurationString
occurs three times. Four non-reused compiled writers,
0x2506b50 +355, 0x250a9c0 +405,
0x25c1440 +118 and 0x25c17f0 +143, place UnvalidatedMap at 0x5ef102. The hypothesis
that the names are adjacent predicts 0x5ef110 at +92. No independent
reference for Outcome at 0x25d4cb0 was established. It remains masked.

The table and two Content checks measure ten intermediate lane candidates. The target
was used to identify these sequences. This tests consistency within
this image. It does not establish general linker ordering or a unique
semantic type for every adjacent string. [comparison.json](comparison.json)
records alternative copies, anchors, field offsets, displacements and masks.

[bindings.py](bindings.py) uses the four wide codegen units of the
inline-maps build. Match the complete unlinked section, all relocation
records and their ordered referents. Require global symbol binding in
the objects and retain the entire name including the LLVM suffix.
Only other non-reused, relocation-qualified RE-010 functions with starts
in [0x1400000,0x2624460) supply peer operands. Repeated sites are
deduplicated by address and offset. The linked Rust wide file is read
as ELF data. [objects.json](objects.json) preserves both helper bodies.

* Two complete 78-byte FDEs at 0x159fc50 and 0x25eab50 equal Marker::to_u8
  byte for byte. Twelve peer sites select only the second. Calls at
  0x25e2464 and 0x25e253a agree. The dispatcher independently placed both.
* Seven peers select 0x64e4d08. The indirect call at 0x25e2975 uses
  that aligned .got slot. The RELATIVE addend points to 0x2eabb50.
  The compiled hex helper is 558 bytes and the pointed-to FDE spans
  398 bytes. Only the GOT operand is resolved. No helper credit.

## Reconciliation and controls

[combine.py](combine.py) starts from the RE-010 unlinked Rust sections
and reads every prior placement from the compiled candidates. The two
independent paths are the [dispatcher](../RE-005-i3912-action-payload-links/)
and the lane's [payload](../RE-005-action-payload-links-24064f0/),
[reverse](../RE-005-action-writers-24064f0/), [frame](../RE-005-action-writer-frames-2406120/),
[Content](../RE-005-action-content-25d4cb0/), [callee](../RE-005-action-callees-2407270/),
[nested](../RE-005-action-nested-245adf0/) and field-table comparisons.
Only non-reused records qualify. Offsets index original ELF relocations.
A destination must agree wherever both paths resolved it. Encode S − P − 4
only at four-byte zero fields. Clearing each path's residual masks
must recover that path's entire section. The comparison rejects a bit
change at each added or retained operand and at byte zero of every FDE.
For the 21 field predictions, overwriting all ten target bodies
with ff must leave the entire prediction record unchanged.

[combined.json](combined.json) records every stage and FDE, with offsets
in [combined.bin](combined.bin). Of 91 prior windows, 79 already have
dispatcher placements. 676 fields agree with the initial dispatcher evidence. Retain its four additional
placements at 0x240beb0 +106, +130, +368 and +468. The short-symbol
witnesses alone conflicted across dispatchers for both write_str and
write_uint. The parent-specific comparison independently selected those
operands. The union adds 836 placements over that original dispatcher baseline.
48,354 → 51,435 equal bytes of 51,506, 74 raw and 17 qualified only.
23 four-byte masks remain. No added windows, helper or twin counts.

### Reconciliation with main at 63143ce47b

The [data comparison](../RE-005-i3912-action-payload-data/) from 1075ff88c9
already supplies 435 of those placements across 78 functions. Rewind
the data candidate to the original dispatcher masks and require equality
before combining. All 1,111 placements shared with the lane agree. Keep
the four additional dispatcher fields. Eighteen entries stay unchanged, including
0x240beb0. The other 73 have 401 additional predicted fields. Across the 91 functions the baseline now has 50,092 equal bytes
and 13 raw matches. The 1,343 additional equal bytes make 61 more
functions raw. The hash of combined.bin is unchanged. The final lines
of offline.log show this replay. Earlier numbers use the original baseline.

## Reproduce

Use the [original Rust build tree](../RE-005-action-payload-links-24064f0/README.md#reproduce)
and the locked offline [writer builds](../RE-005-action-writer-frames-2406120/README.md#reproduce)
twice with fresh target directories. Linux x86-64, rustc 1.95.0, ThinLTO,
opt-level 3, overflow checks, save-temps, four jobs. Replay in the current
tree with the resulting INLINE4 directories. [offline.log](offline.log)
includes both object replays, tool versions, hashes and target excerpts.

```sh
d=research/work-items/RE-005-action-field-tables-25e2390
python3 -B "$d/fields.py" --objects work/rebuild9/INLINE4
python3 -B "$d/fields.py" --objects work/clean5/INLINE4
python3 -B "$d/fields.py"
python3 -B "$d/combine.py"
python3 -B -m unittest tests/test_alt_action_serializers_115.py tests/test_action_wire_payload_links_115.py tests/test_action_wire_payload_data_115.py
objdump -d -Mintel --start-address=0x25e2390 --stop-address=0x25e2add artifacts/node/115/hl-node | grep -E '25eab50|64e4d08|5f15a1|5f15a8|5f15fd'
readelf -Wr artifacts/node/115/hl-node | grep -E '000000000(64e4d08|6432d[345]8|642f0[cd]0) '
(cd "$d" && sha256sum -c MANIFEST.sha256)
make verify catalogue-check
```

The [unwind checks](../RE-005-action-unwind-2407270/), helper comparisons
and their outstanding CIE, LSDA, data and path differences remain separate.
Full helper, GOT, vtable, relocation and whole-component identity remain
open. No gate change. Next check the write_sint call at 0x25e4490 +407
against the 2,233-byte extent at 0x25e92f0.
