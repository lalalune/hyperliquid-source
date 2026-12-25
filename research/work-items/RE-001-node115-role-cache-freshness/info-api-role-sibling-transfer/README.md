# RE-012 #3921 Info API guard removal and sibling redistribution

Component info-api. Shared rust-alloc dependency, Linux x86-64 node #115,
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 9da88448ab7e9ff63bb90e6e9ee045fa40ece6d1.

## Reproduce

From repository root, Python 3.12.3, GNU binutils 2.42, rustc 1.95.0.
Reuse the two locked offline tikv-jemallocator builds from the preceding
root contraction comparison or prepare them with the loop.

```sh
set -eo pipefail
d=research/work-items/RE-001-node115-role-cache-freshness
for i in 1 2; do bash "$d/info-api-role-teardown/build.sh" work/midec25$i; done
q=$d/info-api-role-sibling-transfer
python3 -B "$q/check.py" work/midec25{1,2} | cmp - "$q/offline.log"
sha256sum -c "$q/MANIFEST.sha256"
```

## Evidence

Change types: non-ui
Test results: root contraction replay and manifest passed after sync.
Both new offline builds passed byte, relocation, CFI and mutation checks.
Runtime logs: offline.log records both objects, raw and placed bytes,
FDEs, four leaf xrefs, literal hashes, locations and dynamic bindings.
Only static target reads and Rust object compilation.
Proof of change: follow the callback through 0x153aa70 and 0x156eeb0
to 0x149dfc0. Both paths call 0x149d550. Its calls at 0x149da28 and
0x149df16 reach bulk_steal_left. Sites 0x149da3f and 0x149df35 reach
bulk_steal_right. The probe leaf has two relocations to each symbol.
GNU readelf truncates the leaf section heading, so select its unique
prefix from the full nm symbol. Leaf instruction identity remains open
in this probe.

## Implementation and comparison

The independent singleton-remove unique.rs BTreeSet probe emits both
licensed alloc helpers under opt2. Before this comparison the foundation
catalogue recorded 32 relocation bytes for the left body and none for
the right. Here we place every relocation of these fresh objects,
16 and 13 four-byte fields respectively. No masks. Text VA minus 4096,
rodata identity, data.rel.ro VA minus 8192. CFI compares operations
without nops or displayed PCs. No CIE or whole ELF assertion.

| Target FDE | Raw | Placed |
| --- | --- | --- |
| 0x1498950..0x1498be4 | 597/660 | 660/660 |
| 0x1499210..0x14994eb | 679/731 | 731/731 |

The left donor requires sufficient left length and room on the right.
The right donor reverses both conditions. The first orders memmove
before memcpy twice and the second reverses those pairs. Both share
an unreachable diagnostic but use distinct node.rs locations. All
seven 24-byte records, their relocated file pointers and 91 path bytes
agree. Swapping donor messages changes both checks. All 1391 text
and 260 unique message low-bit changes were rejected per build.

## Results and limitations

Controller data candidates on this base, raw equality without masks.
Shared alloc attribution. No additional text credit or gate requested.

| VA | Bytes | Meaning |
| --- | ---: | --- |
| 0x45c0be | 51 | right capacity |
| 0x45c118 | 40 | unreachable, counted once |
| 0x45c140 | 50 | left capacity |
| 0x45c172 | 40 | right donor length |

The other two messages already have data coverage. The panic destination
is bound by slot only. No live request or specific tree shape established.
The indirect call at 0x149dc74 uses the immediately preceding load
from the memmove slot. Next compare the merge path and its edge moves.
