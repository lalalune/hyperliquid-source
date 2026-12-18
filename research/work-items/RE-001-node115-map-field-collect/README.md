# RE-001 #3929 · Map field collection at 0x5b9e0c0

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base ba7c4626f7. Foundation research allocation, rust-alloc. ELF VAs.
Which field accompanies each 20-byte key when collecting 40-byte rows?

## Evidence

The unassigned S3 FDE spans [0x5b9e0c0, 0x5b9e433). Caller
[0x4fbe360, 0x4fbebda) builds two spans from the buffer at +0x6b8
using a factor of five then eight at 0x4fbe624 and 0x4fbe8bc.
The calls at 0x4fbe67d and 0x4fbe920 both pass the result on to
0x4dbfa80. That consumer tests length against 64 at 0x4dbfabe and
computes a 24-byte stride on the larger branch.

The collector handles tag 2 as a ring. It advances by 40 and sets
the value pointer to row +24 at 0x5b9e10b and 0x5b9e2e8. Otherwise
it calls 0x5133b60. That iterator uses key address base +184 +20i
and value address base +16i at 0x5133d31. The collector reads the
four bytes at value +8 at 0x5b9e144 and 0x5b9e311. It appends them
immediately after the 20 key bytes. The first allocation uses a minimum
of four elements. The empty path writes a dangling pointer of one.

## Implementation and comparison

[fields.rs](fields.rs) instantiates the repository L1Map iterator and
alloc Vec collector with alignment-one byte arrays for keys and output
fields. Nominal types and the meaning of the other value bytes remain
unknown. Two compiler symbols with the same tree helper select adjacent
fields at +8 and +12. Only +8 matches. The +12 control differs at +0x86
and +0x253, outside the mask.

One complete symbol, zero raw-equal bodies, one relocation-qualified.
856/883 bytes match raw, 851/851 outside eight four-byte PLT32 or
GOTPCREL fields. [records.json](records.json) retains the raw differences,
source and target hashes, FDE, relocation destinations and matching
24-byte exception table at 0x3fa674. The verifier checks each destination,
three GOT addends and the resume import. An instruction flip, truncation,
eight operand changes and LSDA corruption all fail. See [offline.log](offline.log).

The local next symbol is 520 bytes vs 552 in the target. Both use
the same key base, value shift and node offsets. The complete target next
matches the previously registered Wave 20 linked body at offset 244875.
No credit for that helper. Reserve 0x5963a10, allocator behavior, callers,
consumer, CFI and whole-image placement remain open. No gate change.

## Reproduce

From the repository root on Linux AMD64 with rustc 1.95.0 (59807616e),
Python 3.12, pyelftools 0.33 and Capstone 5.0.7. The locked genesis
probe provides tikv-jemallocator. ThinLTO with 16 units and inline
threshold 100 preserves separate collector symbols. With two units
both collectors folded into 1079-byte project functions. The build
reads saved objects only. No capture or probe runs.

```sh
set -eu
p=research/work-items/RE-001-node115-map-field-collect
(cd "$p" && sha256sum -c MANIFEST.sha256)
for out in work/map-field-a work/map-field-b; do
    python3 -B "$p/replay.py" --check "$out" >"$out.log"
    diff -u "$p/offline.log" "$out.log"
done
```

Initial capture used --record then --register and make catalogue.
Next trace the producer of the map at +0x6b8 to identify the field.
