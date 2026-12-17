# RE-002 · Tokio slow join-handle drops and shutdowns

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

| Complete FDE | Original equal | Prior equal | Final equal | Fields |
|---|---:|---:|---:|---:|
| 0x14765b0..0x1476755 | 358 | 358 | 421 | 16 |
| 0x14774a0..0x1477636 | 343 | 343 | 406 | 16 |
| 0x14779a0..0x1477b42 | 355 | 355 | 418 | 16 |
| 0x14781e0..0x1478376 | 343 | 343 | 406 | 16 |
| 0x14786e0..0x1478882 | 355 | 355 | 418 | 16 |
| 0x1478d90..0x1478f35 | 358 | 358 | 421 | 16 |
| 0x1488600..0x1488716 | 236 | 236 | 278 | 11 |
| 0x14893a0..0x1489497 | 205 | 205 | 247 | 11 |
| 0x14895b0..0x14896b6 | 220 | 220 | 262 | 11 |
| 0x14896c0..0x14897c6 | 220 | 220 | 262 | 11 |
| 0x14897d0..0x14898c7 | 205 | 205 | 247 | 11 |
| 0x14899e0..0x1489af6 | 236 | 236 | 278 | 11 |
| 0x16aa7c0..0x16aa962 | 355 | 355 | 418 | 16 |
| 0x16aa970..0x16aab15 | 358 | 358 | 421 | 16 |
| 0x16ab1c0..0x16ab356 | 343 | 343 | 406 | 16 |
| 0x16ab510..0x16ab6b2 | 355 | 355 | 418 | 16 |
| 0x16ab6c0..0x16ab865 | 358 | 358 | 421 | 16 |
| 0x16aba20..0x16abbb6 | 343 | 343 | 406 | 16 |
| 0x16b2b30..0x16b2c46 | 236 | 236 | 278 | 11 |
| 0x16b2d60..0x16b2e57 | 205 | 205 | 247 | 11 |
| 0x16b2e60..0x16b2f66 | 220 | 220 | 262 | 11 |
| 0x16b34a0..0x16b35a6 | 220 | 220 | 262 | 11 |
| 0x16b38e0..0x16b39d7 | 205 | 205 | 247 | 11 |
| 0x16b39e0..0x16b3af6 | 236 | 236 | 278 | 11 |
| 0x2e8e460..0x2e8e560 | 219 | 219 | 256 | 11 |

The HTTP/H2 census contributes twelve slow join-handle drops and
thirteen shutdown methods. The 25 compiler sections match 7,087 of
8,384 bytes before placement. All 335 relocation fields are replayed
from the original metadata. The 50 TPOFF32 fields use thread offsets
relative to -0x460 with addends of zero and eight.

Thirteen task tables in .rela.dyn independently group the poll, slow
join-handle drop, release and shutdown entries. Following one-hop
jump thunks resolves the function addresses. The poll entries are
excluded from this comparison. Each poll calls one task helper five
times and a paired helper between the third and fourth calls. The
earlier deallocation call supplies the remaining per-table destination.
The independent verifier locates these methods by instruction order
and repetition. Each table also points to a 58-byte release method
that corroborates all three diagnostic references. A separate slow
join-handle drop outside the measured set supplies the second diagnostic,
unwind and TLS references.

The comparison covers unmasked complete FDEs. The 335 shifted trials
produce 344 differences. Another 1,546 alternate placements produce 4,154
differences, and a single-bit change fails at each of 8,384 positions.
This establishes the placements for these methods. It does not identify
original generic arguments or an exclusive crate version.

## Offline replay

Run at repository root with Python 3.14, GNU readelf, pyelftools
0.33 and Capstone 5.0.7. The two input roots are fresh extractions
of pinned Rust compiler sections. This check does not recompile
the source probes.

```sh
set -e
p=research/work-items/RE-002-node115-tokio-h2-task-handles-link
base=01575904e0c37539c0959ccd327fc97bebb8b0b6
for rep in a b; do
    old=$(mktemp -d)
    git show "$base:research/byte-windows/deps-wave-3929.json" > "$old/windows.json"
    git archive "$base" \
        research/work-items/RE-002-i3929-http-h2-hyper-tls-census/bodies.bin \
        research/work-items/RE-002-i3929-http-h2-hyper-tls-census/census.json | tar -x -C "$old"
    python3 -B "$p/rebuild.py" --registry "$old/windows.json" --input-root "$old"
done
python3 -B "$p/verify.py" --registry "$old/windows.json" --input-root "$old"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Evidence

Change type is non-UI. [Comparison](linked-comparison.json)
records all field destinations and control hashes.
[Offline log](offline.log) records both replays, hashes and
negative checks. No node execution or network activity was used.
