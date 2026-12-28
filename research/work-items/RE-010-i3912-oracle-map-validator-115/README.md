# RE-010 #3912 · Compiled price map conversion for iii and ppp

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
ELF virtual addresses. Base d406fe0a6c9, integrated at 82c9b39d071.
Static object comparison and reconstruction tests only.

## Evidence

Change types: non-ui

Proof of change: the [vote paths](../RE-010-i3912-vote-oracle-maps-115/)
show words 122 and 129 both calling 0x46c73f0 in all three executors.
The new [Rust function](app.rs) consumes the two-string map and uses
the first clearinghouse's perp metadata. It returns a map of asset
indices to optional nonzero price units. The subsequent change to
pmpo or pmep is made by another function at 0x38b7c70.

The original two builds reproduced the complete FDE 0x46c73f0..0x46c7f4a.
The [offline log](offline.log) includes both comparisons and a replay,
with dependency versions and warnings retained and build paths omitted.
The [object record](comparison.json) includes the raw compiled unwind
records, original relocations, destinations, location data and helper code.

* The [unplaced body](body.bin) agrees in 2,749 of 2,906 bytes.
  All 2,746 bytes outside the 40 four-byte ELF relocations agree.
  Only PC32, PLT32 and GOTPCREL with addend -4 occur. The operand set
  equals the recorded field set. Each GOT reference uses the address of
  its slot, checked separately against the dynamic relocation.
* [Placement](placed.bin) uses S + A - P with the destinations observed
  in #115. The resulting 2,906 bytes agree. The [registry](../../byte-windows/re-010-i3912-oracle-map-validator-115.json)
  retains both candidates. This comparison depends on target placement.
* The two PC32 locations agree by file, line and column, including
  l1/src/perp_meta.rs at 163:38 and 287:28. The CIE, resolved FDE
  including padding, and 109-byte exception table agree. The frame is
  also in the [unwind ledger](../RE-010-i3912-action-wire-unwind-records/unwind.jsonl).
* [Tests](tests.rs) check all 98 status and destination cases recorded
  by the separate #115 interpreter. The test-only ring constructor
  preserves order and repeated keys after reader admission. It is absent
  from the object comparison. The verifier rejects 46 mutations spanning
  code, size, all 40 destinations, a source location and unwind records.

## Build observations

Returning a borrowed String from the price text check and constructing
the length error in a cold helper mattered. A comparison form with
the same check inline and a direct error returned a 2,854-byte body.
The variant with an out-of-line borrowed check took 2,922 bytes,
including an address hoisted before the loop. The extra owned text
consumer in app.rs follows the ledger's padding experiment. Without it
the code agreed but rustc emitted four additional DW_CFA_nop bytes at
the end of the frame. No instructions or unwind records are patched.
These choices identify one working build. Native type names, original
crate boundaries and optimization settings remain inferred.

The probe uses the MIT [map implementation](../RE-004-node115-perp-spot-links-action/harness/base/src/lib.rs)
and [perp metadata lookup](../RE-004-i3908-p02p-perp-price-candidate/l1/src/perp_meta.rs).
The error layout and price constructor adapt the [perp price probe](../RE-004-i3908-p02p-perp-price-candidate/).
Only the constructed error tags are interpreted. Empty String temporaries
affect inlining. The test uses rust_decimal 1.36.0 and the selected
mode-2 path. The ring insertion probe omits promotion to a tree.

## Joint build with the asset lookup

At dd905af0622 the comparison called a 290-byte helper that encoded
the index only after a successful name comparison. The [matched asset
lookup](../RE-004-i3908-b2-asset-lookups/) evaluates that expression
on each visited row. The new err.rs uses its pdi::encode before name
equality. The test with an overflowing dex index and an absent name
distinguishes the two orders. This edge concerns synthetic metadata.
The application already encodes each visited index in PerpMeta.

[Joint results](joint.json) record just the differences from comparison.json
and the new lookup frame, fields and panic locations. The [two clean builds](joint.log)
use 16 codegen units for err.rs. The parent object code, unwind and placed
bytes are unchanged. Its +771 field goes through 0x64e69b8 to 0x421a8b0.
The unlinked child has SHA-256
`62d56eaea55110666c76d2eb107f999ab847a8a60273b6640c1d625aabf10a0a`,
equal to the independent RE-004-i3908-b2 object. Its 248 fixed bytes,
resolved CIE/FDE, and all 284 bytes after placement agree. At +247 and
+260 the source location is l1/src/asset/pdi.rs at 32:14. The other
seven displacements reference the two dynamic imports, allocation, error
handling and overflow panics. The verifier checks each slot and rejects
a changed addend at any of the nine sites. Those downstream callees
are outside this comparison.

Eight direct helper bodies now match outside their fields. Six still
differ. The parser changed from 505 to 517 bytes against 502 in #115.
The other five differences persist. The lookup was already registered
under assets. This adds joint evidence with no extra window or gate.

## Original helper limits at dd905af0622

Seven distinct immediate bodies agree outside their own fields. This
does not resolve their downstream targets. The vector destructor has
a padding difference. The allocator and unwind resume are address-only.
The other seven helper bodies differ as follows.

| Destination | Role | Probe bytes | #115 bytes |
| --- | --- | ---: | ---: |
| 0x3cdc4e0 | insert | 325 | 1,085 |
| 0x390c0c0 | input tree step | 938 | 938 |
| 0x3908620 | output tree step | 938 | 938 |
| 0x421a8b0 | name lookup | 290 | 284 |
| 0x43099f0 | parse decimal | 505 | 502 |
| 0x421e9d0 | scale | 723 | 740 |
| 0x3d57b80 | error drop | 1,412 | 842 |

Both tree steps differ in code and call frame program. No helper, full
executor or component gate is credited by this packet.

## Reproduce

From the repository root with the locked offline dependencies available.
The inert linker leaves the release objects for inspection. Only the
separate Rust test executable runs.

```sh
p=research/work-items/RE-010-i3912-oracle-map-validator-115
bash "$p/build.sh" work/prices-new
python3 -B "$p/verify.py" --build work/prices-new --controls
python3 -B "$p/verify.py" --controls
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
