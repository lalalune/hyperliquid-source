# RE-012 #3921 Info API auxiliary row child cleanup

Component info-api. Linux x86-64 node #115 only, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 02546314eb2626cbd2d5704abdbccc561c1427ea. Independent MIT
projection with Rust sysroot and licensed tikv-jemallocator 0.6.0.

## Reproduce

From repository root on Linux x86-64 with Python 3.12.3, GNU binutils
2.42, rustc 1.95.0. Reuse the two locked offline dependency builds
from aux-table or create them as below. Static object inspection only.

```sh
set -eo pipefail
d=research/work-items/RE-001-node115-role-cache-freshness
for i in 1 2; do bash "$d/info-api-role-teardown/build.sh" work/midec25$i; done
q=$d/info-api-role-aux-child
python3 -B "$q/check.py" work/midec25{1,2} | cmp - "$q/offline.log"
sha256sum -c "$q/MANIFEST.sha256"
```

## Evidence

Change types: non-ui
Test results: make doctor passed. On the unmodified base make verify
failed at tools/gas_auction_price.py, actual SHA-256
5a2e22f05cbbc92735d8fb64ef3b952c30fea858e51b67facb4e19d485468181
versus RE-001-node115-record-insertion manifest
79679c8018319f645f27585874e63fb178d80df880f68646ebe3c46924314f06.
Base make catalogue-check reported stale research/catalogue/components.json.
The preceding table comparison and manifest replayed successfully.
Runtime logs: offline.log records toolchain, both object comparisons,
FDEs, target bytes, exception tables, RELA and negative controls.
Proof of change: aux-table left three opaque calls. At ELF VAs
0x4e5122b, 0x4e5124e and 0x4e51269 the call, tail jump and cleanup
call all reach 0x4e50d90. Text offsets subtract 4096. Exception
sections use identity mapping.

## Implementation and comparison

child.rs projects the 176-byte child. An absent writer has the
high-bit-only sentinel at +72. Otherwise the call at 0x4e50da4
reaches 0x4e507b0, separately attributed to writer cleanup by
RE-001-node115-alt-line-writer-placements. The leading byte allocation
is released for nonzero capacity, followed by a callback on +24 and
a second capacity-dependent release. Writer failure takes the first
release and calls the outlined guard destructor. Ordinary callback
failure still releases the second allocation without repeating the
callback. Both paths use GOT slot 0x64e10a0 relocated to 0x1570bf0.

Two identical builds. Complete FDE 0x4e50d90..0x4e50e33 matches
129/163 raw and 163/163 after placement. The same object's referenced
guard at 0x4e514a0..0x4e514ef matches 63/79 raw and 79/79 placed.
Apply S+A-P to nine and four RELA operands respectively, no masks.
CFA operations agree excluding nops and PC display. LSDA bytes match
at 0x37e6c0 and 0x37e77c. Suppressing guard destruction produces a
90-byte child. Each byte position rejected a low-bit flip in both
bodies. Shifting any child relocation also failed comparison.

## Results and limitations

Controller candidate for the child only. The guard corroborates
the existing storage registration and adds no new coverage there.
Writer and callback remain opaque ABI boundaries. Names and layouts
are projections, with no claim of original types, CIE equivalence,
allocator internals, whole-image identity or a gate. Next resolve the
callback at 0x1570bf0 and its data references from both call sites.
