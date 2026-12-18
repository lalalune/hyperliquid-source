# RE-001 #3929 · Order errors reached by three action tags

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
ELF VAs with exclusive ends. Static only. Catalogue snapshot and source
reference `4c33ea3479e533b46592cb5b0483d155f1b6d9bc`.

## Observations

At 0x46ef710, tags 61, 200 and 392 enter 0x46f302a, 0x46f2ac1
and 0x46f13a9 respectively. All pass the first argument by reference
from payload +8 through 0x41c6920..0x41c6929. That thunk dereferences
the first parameter and tail-jumps through 0x64e80f0 to the previously
uncompared **0x41c9b70..0x41c9f5b**. Six other FDEs also branch to
this formatter. See [summary.json](summary.json). The classification
as action-wire follows that call path and the [record reader](../../../../src/action-wire/src/error_display/record.rs).
It is an inferred allocation shared by the other callers.

The [prior argument study](../../RE-005-node115-action-error-arguments/README.md)
describes the output. Here the compiler reproduces the switch. The first
qword is XORed with 2^63 and selected on sign, else the index is 2.
The natural layout of Order with one String and a wrapped f64 in variant 2
reproduces the niche and +24 numeric field. Other payload arms use +8
(selector 1) and +8/+16 (selector 6). Selector 13 references 0.01 at
0x458e48. The 23 constant arms tail-call writer method +24. The four
dynamic arms call through 0x64df6f0 to 0x1680500. All 27 signed table
entries at 0x7c63cc match the object arm offsets, computed from section
addend minus slot offset. No bounds check precedes the jump. No claim
about invalid enum values or the original private type names.

## Compiled comparisons

[Raw bytes, CFI, displacements and table](comparison.json) from two
independent builds of [order.rs](order.rs) and [oref.rs](oref.rs).
The fixed message text follows the repository's
[nested literals](../../../../src/action-wire/src/error_display/nested.rs).
The tests require complete STT_FUNC and .text FDE extents. The only masks
are four-byte PC32 or GOTPCREL fields with addend -4, 33 and five in the
order body. No placement. Each binding is checked against object data,
another rebuilt function, or the named GOT slot and its RELATIVE addend.

| FDE | Raw equal | Outside relocations | Role |
|---|---:|---:|---|
| 0x41c9b70..0x41c9f5b | 855/1003 | 851/851 | order switch |
| 0x41c6920..0x41c6929 | 5/9 | 5/5 | borrowed order |
| 0x44dbe80..0x44dbeb6 | 44/54 | 42/42 | borrowed price |
| 0x44dbf70..0x44dbf87 | 20/23 | 19/19 | borrowed string |

Only the switch adds an action-wire member. The price callback repeats
the [argument result](../arguments/README.md). The string callback jumps
via 0x64df720 to Formatter::pad at 0x167fa70. The price callback uses
0x64e0a78 to reach 0x1688740 and emits through core::fmt::write. CIEs,
ranges and CFI agree excluding CIE pointer, initial PC, length and trailing
zero padding. The order and thunk source FDEs have four extra zero bytes.

The direct match expression without the inline best helper gives the
same extent but 848 raw and 844/851 outside relocations. At +0x2d0
through +0x2d6 the store and pointer advance occur in the opposite
order. Both versions retain their raw comparison. Removing the first
mask fails in each positive body. Flipping a bit at every byte position
survives masking only inside relocation fields and changes the decoded
destination there. A one-entry table shift fails all 27 checks.

## Risk callback and per-user replacement

[Static rebuild](risk.py) replays the
[per-user reconstruction](../../RE-007-node115-part-risk-29-proof/README.md)
with the production crate, locked dependencies, zero-fuzz patch, two
build jobs and four recon codegen units. No test binary is executed.
The [three object hashes](risk.log) equal the earlier build. The
[records](risk.json) preserve both byte strings and all masks. The
registered 0x3bfa110 calls 0x3ddbb40..0x3ddbc7e, previously open
in this inventory. The callback matches 290/318 raw and 290/290
outside seven relocations. Changing the bucket offset 32 to 24
fails at +0xfe. Its call at 0x3ddbc46 adds the distinct risk helper
0x3674a40..0x3674b3a, 236/250 raw and 234/234 outside four relocations.
The ownership inference uses the typed 112-byte bucket stride and
map replacement through 0x3cebeb0. The actual transformation is
unresolved. The comparison crate uses empty builder stand-ins.
These are packet results only. The caller is counted once.

## Revised provisional function inventories

[Members](members.tsv) gives one row per included VA with prior allocation,
extent, current evidence, comparison and incoming or outgoing witness.
[Inventory replay](inventory_delta.py) recomputes the [parent](../README.md)
graph and normalized shapes. Compared to the [earlier list](../expanded/README.md)
the pinned catalogue takes precedence at an identical FDE, including
dependency tags. It adds 692 new first-party extents. Three more entries
follow the order and outcome thunks and risk callback. Nineteen leave these eight scopes,
including two probable library specializations. The summary lists all
exclusions. The old and new component columns also expose internal
transfers. For example 0x36a5440 moves to exchange and both Tif entries
move outside the lane to serialization. These are allocation conflicts.
The earlier typed evidence still applies. A separate count for each
claim would duplicate the same machine code.

| Component | Proposed | Raw | Reloc only | Unequal | Uncompared | Shapes |
|---|---:|---:|---:|---:|---:|---:|
| action-wire | 3379 | 577 | 2795 | 0 | 7 | 1330 |
| action-dispatch | 691 | 41 | 565 | 0 | 85 | 452 |
| exchange | 555 | 212 | 335 | 0 | 8 | 229 |
| orderbook | 837 | 226 | 607 | 0 | 4 | 298 |
| risk | 764 | 363 | 391 | 3 | 7 | 331 |
| assets | 554 | 112 | 437 | 0 | 5 | 271 |
| fees | 303 | 79 | 222 | 2 | 0 | 154 |
| vaults | 237 | 127 | 109 | 0 | 1 | 106 |

7,320 disjoint extents, 3,041 distinct normalized shapes. Use the
catalogue result when present, then packet comparisons. The 1,737 raw
and 5,461 relocation-only results include inherited comparisons with
unreviewed placement and shared-source assumptions. Five lengths differ
and 117 lack comparisons in this join. An additional 4,856 distinct reachable FDEs
remain outside these proposals, including uncertain table tails. No
component identity gate or total changes. Dynamic writer targets, exact
library ownership, non-FDE functions, whole-ELF layout and downstream
helper implementations remain open. Next trace the 85 open dispatch
members by handler and router.

## Replay

Linux x86-64, Python 3.12, Capstone 5.0.7, pyelftools 0.33, GNU ar and
rustc 1.95.0. The script compiles an rlib and a one-unit ThinLTO staticlib
with -O, overflow checks and edition 2021. It reads the archive as data.
No captured binary or probe is executed. Run at repository root with
the catalogue snapshot available in Git.

```sh
p=research/work-items/RE-001-node115-l1-ownership
python3 "$p/order/rebuild.py" >work/latestorder.log
cmp work/latestorder.log "$p/order/offline.log"
python3 "$p/order/risk.py" >work/risk7.log
cmp work/risk7.log "$p/order/risk.log"
python3 "$p/order/inventory_delta.py" >work/latestdelta.log
cmp work/latestdelta.log "$p/order/inventory.log"
(cd "$p/order" && sha256sum -c MANIFEST.sha256)
make verify catalogue-check
make reproduce
```

## Registration scope

Only the two switch implementations are proposed for the action-wire
shard. wrapper.bin holds the unlinked 0x41c9b70 candidate. outcome.bin is
the unlinked second record from [the tag 403 replay](../arguments/outcome.json).
Compare each against its own object fields. Do not register the thunks,
price or string callbacks a second time. On an unoccupied base the
following uses the existing registrar with an all-shard overlap check.

```sh
python3 "$p/arguments/outcome.py" >work/second-outcome.log
cmp work/second-outcome.log "$p/arguments/outcome.log"
python3 "$p/register.py" --order
python3 "$p/register.py" --outcome
make catalogue
python3 tools/byte_window_overlaps.py
```
