# RE-001 #3906 · Which fields does 0x4dbbc90 compare?

Foundation, Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference tree f4f914116a. One L1Map constructor. No gate change.

## Observations

The mapped inventory bracketed this .text FDE. The replay verifies
[0x4dbbc90,0x4dbbe72), file [0x4dbac90,0x4dbae72), and disassembles
from three caller FDE starts to direct calls at 0x59c40a9, 0x5988c4e
and 0x59bd89a. Indirect caller coverage remains open.

The scan uses a 104-byte stride. At 0x4dbbce0..0x4dbbd03 it compares
16 bytes and another four at row+8 and row+24. Only if all match
does it compare the qword at row+0 with its neighbour at 0x4dbbd0f.
Insertion sort 0x53e5ff0 passes row+8 to memcmp at 0x53e60c2 and
compares qwords at 0x53e60c9. Duplicate rejection calls 0x5b505c0.
The distinct path uses 0x516ac30 above 64 rows or 0x5802660 for the
ring. The long sort uses slot 0x64e8248.

The 482-byte control 0x4db7580 matches only after changing seven
destinations. Its vector drop 0x5b4dc20 checks a map at row+72
(ADD at 0x5b4dc35). At 0x5b505d6 the primary destructor advances by
104 and then checks [RBX-72] at 0x5b50602, i.e. row+32. Both use a
96-byte inner stride. The constructor comparison alone cannot select
the placement. The control is excluded.

## Inference and comparison

[key.rs](key.rs) models address and nonce. [rows.rs](rows.rs) combines
the alt-l1map-bulk constructor and alt-l1map-insert map with storage
witnesses following UserNonce and UniqueKeyState in
RE-008-node115-vendored-p02-decoders. The comparator evidence supports
a 20-byte key part followed in comparison order by a u64. Domain names
and payload semantics remain inferred. The build uses two direct rustc
libraries and the composite-rows allocator driver. This compilation
boundary is a reproducible experiment, not a recovered Cargo graph.

Two clean ThinLTO builds agree on the records and constructor bytes.
440/482 agree raw and 434/434 outside 12 four-byte PLT32 and GOTPCREL
fields. Derived equality instead emits 491 bytes. The replay requires
zero source fields, -4 addends, matching symbol roles, opcodes and
destinations. It checks import identities, relative slots, resume stub,
CIE and FDE instructions allowing trailing zero padding, and 52 LSDA
bytes. Truncation, extension and a bit flip at every byte position
are rejected for every qualified comparison.

Twenty-one helper extents qualify, seventeen distinct compiled bodies.
The tree path includes bulk_push 0x4cfeef0 (2,401/2,517 raw, 2,397
outside 30 fields, 88 LSDA bytes). Its PC32 operands are checked against
the original assertion strings and Location records including path
relocations. The repeated vector and row cleanups each count once.
[census.json](census.json) retains
the exact hashes, operands, unwind bytes and gaps.

## Comparison with the registered copy

At c6f0aa41fc the #11355 entry for 0x4dbbc90 reuses 0x3cbbb20.
The independent build gives the same constructor body hash and field
positions. This packet checks the calls that the copy analysis marked
as different. The table lists operand offsets from the constructor
start and the raw comparison for each destination in this build.

| Offset | Earlier callee | Callee at 0x4dbbc90 | Raw bytes |
| --- | --- | --- | --- |
| +0x99 | 0x3da3970 | 0x5b505c0 | 172/196 |
| +0xec | 0x3892ee0 | 0x516ac30 | 398/453 |
| +0x19f | 0x3d030e0 | 0x4df2360 | 71/86 |
| +0x1b4 | 0x3d04fb0 | 0x4df3480 | 171/196 |

The [cross-check](../RE-001-node115-l1map-address-nonce/differing.py)
decodes these direct calls in both bodies and requires the local
relocation symbol to name the compared helper. It uses the offsets
from `differing_fields` in
[the copy evidence](../RE-001-node115-exact-copy-registration/differing.json).
Other pairs with different addresses can have equivalent referents.
No new coverage is claimed.

Across the six packets the [log](differing.log) covers 18 such call
sites and 16 distinct compiled helper bodies. The vault and paired-map
destructors each occur twice. Counted once per address, these callees
match 3,729/4,186 bytes raw and 3,682/3,682 outside 126 fields.
The six constructors match 2,825/3,092 raw and 2,788/2,788 outside
76 fields. These totals describe direct comparisons only.

Run each packet's census before the
cross-check to rebuild all six inputs. The names of the original
generic types remain unknown.

## Reproduce

From the repository root on x86-64 Linux with Python 3.12.3, Capstone
5.0.7, pyelftools 0.33 and rustc 1.95.0. [offline.log](offline.log)
records the commands with 16 codegen units, opt-level 3 and overflow
checks. Only the independent Rust tests execute. They cover offsets,
key ordering, nonce extrema, duplicates and lengths 0, 1, 2, 20, 21,
64 and 65.

```sh
p=research/work-items/RE-001-node115-l1map-address-nonce
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/census.py"
python3 -B research/work-items/RE-001-node115-l1map-address-nonce/differing.py
python3 tools/byte_window_overlaps.py
make verify catalogue-check
```

Regenerate the comparison with census.py --write.

## Remaining gaps

Source/target extents differ at 0x524dfb0 (332/201), 0x585ff10
(516/294), 0x5963650 (252/233) and both long sorts (268/284).
Next compare the inner value drop with a separately compiled vote
type to isolate inlining at 0x585ff10. Remaining indirect calls,
other data and vtables, final placement and whole-ELF identity stay open.
