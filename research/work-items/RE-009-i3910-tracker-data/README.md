# RE-009 #3910 · Storage row tracker unwind records

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static comparison of ten first-party Storage data windows for the
[five existing tracker entries](../RE-009-i3910-tracker-placement/README.md).
Each frame description entry (FDE) is 84 bytes. Each language-specific
data area (LSDA) includes its final compiler alignment bytes.

| Tracker | Inbound call | FDE | LSDA | LSDA bytes | Sites | FDE / LSDA offsets in data.bin |
|---|---|---|---|---:|---:|---|
| LtHash slot 0x3704210 | 0x3d49419 | 0x11febf8 | 0x2c0050 | 96 | 15 | 0 / 84 |
| LtHash code 0x3704880 | 0x3d48c8e | 0x11fec4c | 0x2c00b0 | 96 | 15 | 180 / 264 |
| LtHash account 0x3704e80 | 0x3d49c0d | 0x11feca0 | 0x2c0110 | 96 | 15 | 360 / 444 |
| Archive tx hash 0x51eb7f0 | 0x57c52b0 | 0x132fd9c | 0x396164 | 76 | 11 | 540 / 624 |
| Archive block hash 0x51ebd90 | 0x57c4b9b | 0x132fdf0 | 0x3961b0 | 76 | 11 | 700 / 784 |

The Rust objects agree on 805/860 bytes before placement. Each FDE has
three four-byte link fields, including one already-equal byte. All 800
bytes outside these fields agree. After computing the 60 field bytes,
[data.bin](data.bin) agrees on **860/860** with no masks or dynamic
relocations. There is no further function credit or milestone change.

## Independent placement

[extract.py](extract.py) reads only fresh Rust 1.95.0 objects. It checks
the compiler symbol, code size and unwind relocations and exports each
whole unlinked record in [compiler.json](compiler.json). The two archive
functions use the same specialization. The five unplaced code slices
reproduce the [original compiler text](../RE-009-i3910-table-entry-count/rebuilt.bin).
Two separate builds agree on all exports. Whole object digests vary.

[check.py](check.py) takes the initial PCs from the five outside calls.
For the runs between 0x3704070 and 0x3705490, and between 0x51eb190
and 0x51ec330, it assumes contiguous records in call-target order.
It advances from the preceding FDE and subtracts the compiler LSDA
lengths from the following LSDA. The opposite boundaries, including
the preceding table's four-byte alignment, must also agree. Both
neighboring FDEs refer to the same CIE at 0x103d604. Its personality
slot is the unique RELATIVE relocation to the registered Rust standard
library personality at 0x5cad7b0.

At FDE address P the three fields are P + 4 − CIE at +4, PC − (P + 8)
at +8 and LSDA − (P + 17) at +17. The checker withholds the five
header pointers from placement and checks them afterward. It rejects
any placement read intersecting the five target functions or the ten
records. The [results](records.json) include the outside section reads,
per-field values, raw mismatch offsets, placement comparisons and 67
decoded sites. Call ranges and landing pads must fall on instruction
boundaries in the unplaced compiler text.

The [offline run](offline.log) rejected 860 single-byte mutations, 20
shifted starts, ten injected dynamic slots and both exchanged archive
table pointers despite identical table data. Reversing the assignment
order changed the three LtHash FDEs and LSDAs. Raising the slow-scan
threshold changed the machine code while leaving the unwind records
identical. The latter control limits what the metadata alone establishes.

No overlap appeared in either registry root or its shards at
`d5f03f761b0f3a6c783c49c1cab5d845b85bcbbc` or in the integration tree.
The common CIE, the Foundation argument cell, existing data objects and
filenames are outside these ten rows. This check does not establish a
whole-program link or runtime equivalence.

## Reproduction

Run from the repository root using Linux x86-64, the offline dependencies
and compiler from the [tracker build](../RE-009-i3910-tracker-placement/build.sh),
Python 3.12, Capstone 5.0.7 and pyelftools 0.33. The final check also
runs independently with the retained export. No linked program runs.

```sh
p=research/work-items/RE-009-i3910-tracker-placement
q=research/work-items/RE-009-i3910-tracker-data
(cd "$q" && sha256sum -c MANIFEST.sha256)
nice -n 19 bash "$p/build.sh" tracker-data-a
nice -n 19 bash "$p/build.sh" tracker-data-b
nice -n 19 python3 -B -O "$q/extract.py" work/tracker-data-a work/tracker-data-b
nice -n 19 python3 -B -O "$q/check.py"
```

The build excerpt uses fresh scratch names. Its `prior.bin` is a copy
of the pinned original compiler text. Pass `--sidecar work/tracker-data.json`
to the last command to export the proposed rows and evidence digests.
