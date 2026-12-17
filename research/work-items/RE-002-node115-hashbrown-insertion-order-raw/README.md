# RE-002. Insertion sort key order

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The [safe Rust probe](rows.rs) calls sort_by_key on 24-byte rows.
The 238-byte insertion_sort_shift_left function emitted with four
codegen units matches all three complete .text FDEs at 0x26cd140,
0x4375920 and 0x53ec110. Each matches the same [unmodified compiler
section](bodies.bin) including its SHA-256. The total over distinct
addresses is 714/714 bytes. No relocation or other masking is used.

In both comparison paths, the unsigned 32-bit value at offset 8
sorts in descending order. Equality selects the unsigned comparison
of the 64-bit value at offset 0 in ascending order. The two conditional
moves occur at function offsets 117 and 215. Shifts move 24 bytes
per row. The Rust field names and the last 12 bytes of payload are
layout projections. Original row types remain unknown.

The [earlier Wave 2 candidate](../RE-002-i3929-harness-same-extent-wave2/)
at 0x26cd140 is reproduced byte for byte by the prior projection,
sorting by the 64-bit field first, then the 32-bit field ascending.
The [controls](alternatives.bin) preserve all seven alternative
compiler sections. With four codegen units the prior result matches
224/238 bytes. Ascending primary keys differ at offsets 110 and 207.
Signed primary keys differ at offsets 115 and 213. The one-unit
build produces four 221-byte sections. They receive no aligned score.

The [rebuild](rebuild.py) verifies every 238-byte .text FDE and
decodes eight incoming calls from separate FDEs. All 5,712 single-bit
changes and six extent changes fail. The [records](records.json)
contain symbols, prior hashes, differences and callers. No captured
node or compiled probe is run.

## Offline proof

The [log](offline.log) records two independent builds. Use rustc
1.95.0, pyelftools 0.33 and Capstone 5.0.7 on Linux x86-64.

```sh
set -eu
d=research/work-items/RE-002-node115-hashbrown-insertion-order-raw
(cd "$d" && sha256sum -c MANIFEST.sha256)
mkdir -p work
for run in one two; do
    build=$(mktemp -d "$PWD/work/insertion-$run.XXXXXXXX")
    python3 -B "$d/rebuild.py" "$build"
done
```
