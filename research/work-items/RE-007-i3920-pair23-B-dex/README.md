# RE-007 #3920 · DEX registry copies, callers and the 393-function list

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Registry and source baseline `979e2fa219541d989738686f494d3d5c00d0d557`.
This independent static review asks which historical gaps persist, what the
masked calls reach, and whether two equally sized constructors belong on the
same path. All addresses are ELF VAs. Ranges are half-open. MIT.

## Observations

**Batch 9.** The [earlier attribution](../RE-007-node115-dex-registry-decode9-attribution/README.md)
had one missing element decoder. Its visitor label at `0x27f4580` still says
“not compared”. The call at `0x27f461e` is `e81d501cff` and reaches
`0x19b9640..0x19b9fe0`. This complete FDE matches the
[vendored p02 decoder](../RE-008-node115-vendored-p02-decoders/census.json)
at 2,313 of 2,464 raw bytes and all 2,308 bytes outside 39 fields. The
compiled tuple visitor uses stand-ins `NodeIp, u64`. The second call
at `0x27f468d` is `e83e5e5b00` to `0x2daa4d0`, a separate 408-byte
map builder registered as a copy of `0x2da2170`.

[edges.tsv](edges.tsv) verifies both E8 operands for **all 17** visitors
against the recorded decoder and builder starts. Each caller has a success
tag test `3c09` at +0xa8, a 16-byte load at +0xb0 and the
`0x8000000000000001` sentinel at +0x11b. The 17 visitors,
17 element decoders and 17 builders occupy 8,330, 39,628 and 6,968 bytes.
Every one of those 51 extents matches outside the listed fields.
They remain foundation allocations including 17 vendored decoders.
This resolves the comparison question while leaving type arguments and
callees inside the decoders and builders open.

**Three field visitors.** `0x2bac580`, `0x44643f0`, `0x5479010`
share one 969-byte Rust excerpt and one DEX allocation. All differ from
the probe only at bytes 20 through 23. The three LEAs address
`0x6091e0`, `0x7cf280`, `0x9264d0`. Recomputing the signed table
entries yields the same 11 instruction offsets in each FDE. See
[tables.tsv](tables.tsv) for the actual bytes and destinations.

**Setters and continuations.** The older [failed comparisons](../RE-007-i3920-dex-pair-target-collect/README.md)
remain useful counterexamples. The registered [setter bodies](../RE-007-node115-dex-registry-set-price-pair/README.md)
reproduce all 493 bytes outside eight fields per 525-byte FDE.

| Shared caller | Setter | Raw equal | Collector | Continuation | First of four direct calls |
|---|---|---:|---|---|---|
| 0x28cd7a0 | 0x2bf2a60 | 493 | 0x234d370 | 0x2beecd0 | 0x28d2e05 |
| 0x538cd30 | 0x54cf1b0 | 495 | 0x5b97860 | 0x54cae80 | 0x539200b |
| 0x5397b50 | 0x54cf3c0 | 499 | 0x5b97860 | 0x54ca6b0 | 0x539ce2b |

Each shared caller reaches its continuation in two ways. The setter calls
it at +0xcf. A separate block of the shared caller calls it four times
at 13-byte intervals with ESI set successively to 0, 1, 2 and 3.
All three 1,990-byte continuation FDEs have the same four dispatch
targets relative to the entry (+0x44, +0x202, +0x1c2, +0x1e2) and
the same seven relative targets from a second table at LEA +0x428.
The program checks instruction boundaries for each destination.
The continuations remain outside this source comparison.

**Book constructors.** The [old PerpDex candidate](../RE-007-node115-m-dex-registry-a/README.md)
is 476 bytes against 477 and is excluded throughout the baseline.
The [paired Rust candidate](../RE-007-i3920-pair23-A-book-constructor/README.md)
is reviewed separately in [book-review.log](book-review.log).
Its 477-byte body matches 437 bytes raw at `0x38cca40`, 438 at
`0x23e6390`, and all 434 outside the ten fields and TLS rewrite in each.
All 20 decoded target operands agree with the companion record.
Two helper lengths differ on both paths (63 vs 83, 138 vs 180).

* The [registration path](../RE-007-i3920-dex-registration-commit/README.md)
  at `0x2c46dc7` calls via `0x64e7c38` to `0x38b3f90`,
  which calls `0x3f10940` at `0x38b4230`. Its call at `0x3f10952`
  reaches `0x38cca40`. Cleanup +0x1ca reaches `0x38ed080` (78 bytes).
* The [SpotDeploy guard](../RE-010-node115-dispatch-spot-pairs/README.md)
  is called at `0x29489ef`. It calls `0x2c53850` at `0x2c56a27`.
  That continuation calls `0x23e6390` at `0x2c53c01`. The next
  instructions use capacity +0x3ad8, data +0x3ae0 and length +0x3ae8
  and pass 0x120 bytes to the copy. Cleanup +0x1ca reaches `0x242d670`
  (428 bytes), far larger than the probe's 78-byte helper.

**HyperEvm.** The [EVM rebuild](../RE-011-evm-hyper-rmp-33b8530/README.md)
for `0x4bf7ee0` matches 15,821 of 16,811 raw bytes and all 15,771
outside the 260 fields. Two direct calls reach `0x4aeb2f0`. Two pairs of
GOT calls resolve via `0x64e2988` and `0x64e2990` to `0x434b9a0`
and `0x434b950`. The registry allocates this row to EVM (#3918).

## Inventory and attribution

[closure.tsv](closure.tsv) joins the historical 393 rows with decoded LEAs
to relocated first-party panic Locations, the RE-001 owners and inventories,
and the baseline byte registry across all components.
[historical.txt](historical.txt) holds the 116 exact extents found at
`42a0081a4573d2d320bd493baf903daecf3cabcb`. The 20 business entries
had no direct DEX Location and were already listed at that revision.

| Historical set | Then | Additional listings | Still unlisted | Unlisted bytes |
|---|---:|---:|---:|---:|
| Previously listed | 116 | 0 | 0 | 0 |
| DEX Locations only among first-party sources | 134 | 31 | 103 | 264,529 |
| DEX plus another first-party Location | 143 | 3 | 140 | 835,651 |

Total registered across components grew from 116 (62,162 bytes) to 150
(91,853 bytes) in this list. Only 107 of the 150 are allocated to DEX.
The shared additions are the three 820-byte tracker bodies `0x2753b90`,
`0x5aed910`, `0x5aedc50`. All three parked 777-byte vault lookup rows
are also present. Filter column 6 for a dash to reproduce the unlisted set.

**Inferences.** The two constructor paths support separate PerpDex and
spot book allocations. The [function inventory](../RE-007-node115-dex-registry-function-inventory/README.md)
had counted the spot constructor as a DEX copy. Its proposed denominator
of 571 warrants review. The first three large shared rows `0x54a9c70`,
`0x54b66b0`, `0x2bdf8f0` each call a distinct
[retain/reset helper](../RE-001-node115-exchange-l1map-retain-reset/README.md)
and reference five non-DEX components. Their inventory and caller evidence
supports exchange begin-block ownership. The other three large callers
in the setter table reference vote_global, spot_meta and quantity code.
The four explicit selectors and the separate setter route support treating
them as exchange dispatch callers. Neither group should be assigned solely
from inlined DEX indexing. The remaining ownership leads in the TSV are
unreviewed, particularly the shared functions that lack a proved owner.

## Reproduce

From the repo root with the #115 artifact, `make fde-index` output,
Python 3.12.14, Capstone 5.0.7 and Git. Tested on Darwin arm64.
The final command for the historical extraction requires the Git object
above. The constructor review uses the companion packet only.
No captured code runs.

```sh
p=research/work-items/RE-007-i3920-pair23-B-dex
a=research/work-items/RE-007-i3920-pair23-A-book-constructor
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py" | diff - "$p/offline.log"
python3 -B "$p/verify.py" --constructor "$a" | diff - "$p/book-review.log"
python3 -B "$p/verify.py" --history | diff - "$p/offline.log"
```

Initial generation used `--history --write` at the baseline. Replay checks
the pinned rows, so later registrations stay outside this snapshot. The
script checks PC and extent from each actual .eh_frame record pointed to
by the index. It verifies target and excerpt hashes and independently
decodes eligible operands. [comparisons.tsv](comparisons.tsv) preserves
the raw difference offsets (inclusive runs), hashes and canonical IDs.
The 565 DEX windows cover 654,946 bytes, 616,902 raw equal. 143 bodies
match raw, 422 only after normalization, zero aligned bodies fail.
The DEX masks comprise four bytes each for 3,699 PC32, 4,452 PLT32,
1,957 GOTPCREL and five GOTTPOFF fields. Each TLS relaxation also
covers the three bytes of the checked register-preserving MOV rewrite
with offset -0x450. This leaves 614,479 comparable bytes outside masks.
[offline.log](offline.log) keeps the separate review groups.

All 70 corruption controls failed as required. For every visitor, modifying
the success tag or shifting the field failed comparison. Flipping the low
byte of either direct call displacement survived the mask but failed the
independent callee check. A 476-byte extent and substituting the PerpDex
cleanup target on the spot path also failed.

## Limits

This is a static recheck of committed compiler excerpts and the paired
candidate. No additional Rust rebuild, compiler provenance, whole-module
identity, full call closure, original type assignment or runtime behavior
is claimed. Only the 77 listed call sites and 12 tables get the additional
edge/table checks. Historical registry listings outside the comparison
groups are extent and target hash joins. Direct LEAs miss indirect references.
No gate or registry edit is requested. Next recover the three 1,990-byte
continuations and test their targets and cleanup under both state layouts.
