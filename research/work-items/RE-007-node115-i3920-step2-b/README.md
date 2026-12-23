# RE-007 · #3920 · HIP-3 sub-deployer row update and empty-set removal

lalalune/hyperliquid-source issue #3920, worker b. Linux x86-64 node #115 only,
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Original base `3cd8446c63d55ccd4a9908f5bf4388fc25984a79`. Shared checkout
rechecked at `3483a634ba9cdf32ecf21f2831f5073bf8270604`. Independent MIT Rust.
All native coordinates are ELF VAs with exclusive ends.

Can the registry replace an owned permission table only after accepting the
whole list, and can one source build reproduce the full row operation and
the ring filter that removes empty sets?

## Evidence

- Change types: non-ui
- Proof of change: Direct assignment through `?` gave a 622-byte caller
  against 634. Binding the successful table first produces the full 634
  bytes after placement. The same build produces 1,292 bytes of rust-alloc
  code for the ring operation. [Candidate rows](candidates.json) use only
  [unplaced compiler bytes](bodies.bin).
- Test results: [Offline log](validation.log) records two identical sets of
  16 crate objects, the separate baseline, three Rust tests, 38 archived
  cases, 3,852 rejected single-bit changes, 12 boundary checks, 23 redirected
  targets and 23 missing fields. The ordinary replay reproduced the saved
  files. The repository's `byte_progress.compare` also qualified both rows
  with zero differences outside relocation fields.
- Runtime logs: [validation.log](validation.log) and [records.json](records.json)
  include the commands, input and object hashes, raw source and target bytes,
  difference offsets, all RELAs, conditional placements, cross-references,
  exception data and unsuccessful comparisons. Only independent tests ran.
  Repository-wide make checks belong to the coordinator.

| Complete .text FDE | Allocation | Equal raw | Equal outside fields | After placement |
|---|---|---:|---:|---:|
| 0x448cad0..0x448cd4a | dex-registry | 604/634 | 602/602 | 634/634 |
| 0x454e780..0x454ec8c | foundation, rust-alloc | 1,232/1,292 | 1,232/1,232 | 1,292/1,292 |

One normalized-only candidate per allocation, zero raw-equal candidates.
Only the first is DEX implementation credit. No registrations or gate edits.

## Selection and prior work

[Ownership review](../RE-007-i3920-dex-ownership-review/) and
[function inventory](../RE-007-node115-dex-registry-function-inventory/)
identify the indirect-slot operation and change loop. The
[apply oracle](../RE-010-node115-sub-deployer-table-insert/) and
[action packet](../RE-010-node115-set-sub-deployers-action/) establish
behavior. The [entry rebuild](../RE-001-node115-l1map-subdeployer-entry/)
covers a different child at 0x3cc80a0. The earlier i3920-a/b and pair-a/b
work concerns auction admission, fee reading, book construction and
reserve-weight unwinding. Both parked issue groups, 0x4527670, both
constructors, 0x54db480 and 0x54dcd30 already have comparisons.

[Live check](live.log) scanned inline and listed shards of
`research/byte-windows.json` at the recheck revision. The 583 first-party
DEX rows comprise 144 with equal source and target SHA-256 and 439 with
different hashes. The 134 dependency rows are separate. Of the ten open
inventory rows, 0x55883a0 and 0x5588670 now belong to action-dispatch.
Neither proposed interval overlaps a live row. No duplicate was found
among local step2 candidate files. The seed catalogue is empty. The
snapshot is historical and does not gate replay. No hosted PR count or
submission was attempted offline.

## Observations

The direct chain through the unregistered intermediates is present on both
sides. Each Rust edge is followed by symbol from the producing object.
The three incoming #115 calls use slot 0x64e7c68 with RELATIVE addend
0x448cad0. Replay walks the unwind header, checks body extents directly
from .eh_frame, decodes whole callers and checks the instructions.

| Native caller | Site | Destination |
|---|---|---|
| 0x2c47660, 0x55aca20, 0x55b2720 | 0x2c4a7ef, 0x55afbcd, 0x55b58cd | 0x448cad0 via slot |
| 0x448cad0 | 0x448cb46 | 0x469e2e0 change loop |
| 0x469e2e0 | 0x469e7a4 | 0x3ce9710 map retain |
| 0x3ce9710 | 0x3ce976c | 0x454e780 ring retain |

At 0x448cae8 the word at row+0x378 equal to 2^63 selects 0xf3.
Otherwise the pointer at +0x4a0 supplies a table at +0x50 and 20 bytes
at +0x70. The caller passes a present option in r8, the table address
in rsi, items and count in rdx and rcx, and a stack result in rdi.
A tag other than 0x1a2 at 0x448cb4f reaches 0x448cbc8 and propagates
the error without replacing the table. On success, two 16-byte loads
stage the returned table before destruction of the old value.

The 28-byte exception section at 0x33b314 distinguishes three cleanups.
If the change loop unwinds, 0x448cd21 saves the exception and proceeds
to item cleanup. An unwind during ring destruction reaches 0x448cceb,
which releases nonzero capacity at 32 bytes per row. The tree destructor
unwinds to 0x448cce6. Both old-table cleanup paths reach 0x448cd06 and
install the staged value before releasing the item buffer and resuming.
The ordinary replacement stores start at 0x448ccc9. On ordinary error
or success the item buffer is released for nonzero capacity at 22 bytes
per item. These are static exception paths, without induced target panics.

The filter scans 32-byte rows, adjusts for wraparound and checks the set
length at row+24 at 0x454e7db and 0x454e848. Its panic message and
`Location` match at 0x457ee0 and 0x648f380, with the latter pointing to
the compiler's alloc vec_deque/mod.rs path at 0x44f0e9, line 971 column 9.

## Implementation and comparison

[update.rs](update.rs) adapts the established behavior of
`src/dex-registry/src/{schema,sub_deployers}.rs` to an owned item vector,
the repository L1Map, nested action enums from
[the lookup reconstruction](../RE-001-i3920-hip3-check-and-subdeployers/),
[spot retention](../RE-001-node115-l1map-spot-retain/) and
[allocator declarations](../RE-001-node115-oracle-row-cleanup/).
The probe implements the real change loop, including two searches for
a new (action,user) pair, a clone, final pruning and the three-user cap.
The row padding, enum names and error endpoints are layout inferences.
Extra iterator consumers influence inlining. A separate reset consumer
keeps apply from being the final frame in its unit. The preceding
terminal frame had four extra alignment bytes. No frame is trimmed.
A preliminary one-unit build gave 575 caller bytes. The controlled
622-byte comparison in the report uses the final flags and only changes
the assignment. Neither unequal extent receives aligned comparison credit.

[cases.rs](cases.rs) checks the observed sizes and offsets and replays the
pinned earlier #115 interpreter outputs in `oracle.tsv` against the new
Rust implementation. It checks 26 successes and 12 rejections, including
rank order, wrapped starts 4/3 and 3/2, removing untouched empty rows,
a temporary fourth user, duplicate and deployer precedence, unchanged
state on rejection and adjacent row isolation. The all-action synthetic
tree test exercises demotion separately. With 23 valid keys the normal
entry path cannot grow to the 64-row promotion threshold.

Only four-byte ELF PC32, PLT32 and GOTPCREL operands with addend -4 are
excluded from the outside-field count. Each raw field must be zero.
Placement computes destination minus four minus field VA. The caller
uses PLT32 at +0x77, +0x1b1, +0x1e5 and +0x276 for the loop, ring drop,
tree drop and resume. GOTPCREL at +0x195, +0x1c9, +0x232 and +0x26e
reaches 0x64df4a0, resolved to 0x635de30. The loop independently calls
the two drops at 0x469eaa3 and 0x469eadd. The ring's 15 fields, including
both PC32 data references, are listed in `windows[1].operands`.
The 76- and 84-byte FDEs compare after CIE-distance and PC32 text and
LSDA placement. The shared CIE uses the personality slot 0x64efa28.
Both exception sections, 28 and 64 bytes, agree raw.

## Reproduce

Linux x86-64, rustc 1.95.0 (59807616e), LLVM 22.1.2, Python 3.14.10,
pyelftools 0.33 and Capstone 5.0.7. Run from repository root.

```sh
p=research/work-items/RE-007-node115-i3920-step2-b
s=work/i3920-step2-b
mkdir -p "$s"
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py" > "$s/replay.log"
cmp "$s/replay.log" "$p/validation.log"
```

The verifier uses one CPU and serial rustc invocations, edition 2024,
-O, overflow checks, 16 codegen units, local ThinLTO import limit 66,
saved objects and linking disabled. The test executable uses one unit
and the system allocator. No Cargo graph is required. Inputs are checked
by file digest, with a read-only local Git fallback at the original
revision if an input moves. The optional `--emit` writes new records,
candidate rows and compiler excerpts to the assigned scratch directory.
Normal replay checks the published artifacts without rewriting them.

## Results and limitations

Placements use observed destinations. A complete linked image is unresolved.
One compiler truncate dropper reaches different node copies at 0x45312d0
and 0x4532fb0 for retain and destruction. Both compare conditionally,
as do 0x4590c70 and 0x3935f50. These four existing rows receive no credit.

The change loop measures 2,241 versus 2,196 bytes and map retain 1,076
versus 1,381. The 905-byte tree iterator destructor at 0x393fa50 differs
at 19 bytes outside object fields. The 938-byte owning iterator step
at 0x39094e0 differs at 766 such offsets, so its operand layout is
unproved. These are gaps in this build even where separate comparisons
exist. No complete helper closure, original linker order, vtable recovery,
runtime unwind, full registry identity or integrated node claim.
Next isolate the inlining of BTreeMap ExtractIf::next in the map retain
body. The probe calls it twice, while #115 calls remove_kv_tracking
directly at 0x3ce999a.
