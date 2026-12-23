# RE-002 #11389 · Place the descending 88-byte row pivot and drift loop

Foundation, rust-core. Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 553ba374995f70de320e79e71f11d10b8d8108c0. ELF VAs. Static only.

## Results

The controller can use the placed hex in offline.log for existing
node115-p05-f88sort-2ed0380 and node115-p05-f88sort-2ed2e40. Preserve
the unplaced p05 evidence. Neither range adds coverage length.

| Complete FDE | Before | After placement, no masks |
| --- | --- | --- |
| [0x2ed0380,0x2ed047b) | 239/251 | 251/251 |
| [0x2ed2e40,0x2ed369e) | 2110/2142 | 2142/2142 |

Both ThinLTO builds reproduce the source bodies and relocation records.
Only source hashes and start VAs select the old records. No p05 field
targets or measured displacements are used for placement. Apply S+A-P
to the compiler's zero fields. The three pivot calls recurse. The drift
loop references the sole aligned pair of sign bits in the read-only
load twice, the dynamic memcpy slot twice and the unique RELATIVE slot
for quicksort 0x2ef1b80 four times. The previous scratch caller calls
drift at 0x2eeef91. Quicksort calls the pivot at 0x2ef1c7e.

Independent key.rs reproduces the full pivot with an opaque 88-byte
row and the descending unsigned key at +40. It puts positive zero
before negative zero and preserves NaN payload distinctions. Swapping
the comparison operands changes 12 bytes. Omitting each relocation or
flipping one bit at any byte fails exact equality. The row payload
and application type are unknown. This does not establish the imports'
implementations, LSDA, original build flags or a full gate. Next place
quicksort including its two source locations.

## Reproduce

From repository root with make fde-index, Python 3.12.3, Capstone
5.0.7, GNU readelf 2.42 and Rust 1.95.0. The existing locked p05
harness uses release ThinLTO, overflow checks and 5 and 8 CGUs.
Use a fresh disposable work/i11389/float-replay directory for its build.

```sh
d=research/work-items/RE-002-node115-i11389-a/descending-pivot-88
CARGO_NET_OFFLINE=true bash research/work-items/RE-001-node115-p05-float88-sorts/build.sh work/i11389/float-replay
python3 "$d/link.py" | diff -u "$d/offline.log" -
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

Base make doctor reported analysis ready. Base make catalogue-check
failed at tools/byte_progress.py:390 with "Comparison evidence must
be hash-pinned". No shared registry changes.
