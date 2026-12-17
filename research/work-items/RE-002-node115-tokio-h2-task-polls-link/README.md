# RE-002 · Tokio HTTP task polls

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

| Complete FDE | Original equal | Prior equal | Final equal | Fields |
|---|---:|---:|---:|---:|
| 0x147b690..0x147ba75 | 829 | 829 | 997 | 44 |
| 0x147bea0..0x147c2b6 | 878 | 878 | 1046 | 44 |
| 0x147f300..0x147f737 | 911 | 911 | 1079 | 44 |
| 0x147ff20..0x1480318 | 848 | 848 | 1016 | 44 |
| 0x14813c0..0x14817e7 | 895 | 895 | 1063 | 44 |
| 0x14817f0..0x1481c16 | 894 | 894 | 1062 | 44 |
| 0x16ac410..0x16ac826 | 879 | 879 | 1046 | 44 |
| 0x16acc30..0x16ad028 | 849 | 849 | 1016 | 44 |
| 0x16ad030..0x16ad457 | 895 | 895 | 1063 | 44 |
| 0x16ad880..0x16adca6 | 894 | 894 | 1062 | 44 |
| 0x16ae0a0..0x16ae485 | 829 | 829 | 997 | 44 |
| 0x16af530..0x16af967 | 913 | 913 | 1079 | 44 |

Twelve HTTP/H2 poll sections match 10,514 of 12,526 bytes before
placement. Other task methods in the slow-drop and shutdown
work used polls as witnesses. This replay derives every poll operand
without consulting those drops or shutdowns.

A five-byte jump identifies the poll in each task table. The scheduler,
deallocator, output reader and release slots supply four independent
entry points. Following the output reader to its 169-byte stage drop
and comparing its inner edge with the cleanup's edge selects a family.
The raw deallocator's first slot distinguishes scheduler variants.
The matching cleanup pair identifies the repeated task call, the local
deallocator and the core poll. Two polls use the same 247-byte task helper, which shares an
inlined call with the associated 390-byte core method.

Each poll uses two adjacent four-entry dispatch tables. A separate
poll at 0x2e8e040 provides their pattern, diagnostic slots and the
common cleanup and TLS references. A scan of aligned .rodata yields
one matching pair per target. All eight destinations are instruction
boundaries in the unlinked section. The second table uses an addend of
12, addressing the first table plus 16 bytes. The independent Capstone
verifier checks every external call and the 72 thread-local fields.

All 528 fields were replayed. Shifting one destination at a time gives
545 differences. Another 2,688 substitutions give 5,961 differences.
A single-bit corruption fails at every position. Original generic types
and unique package versions remain unresolved.

## Offline replay

Run at repository root with Python 3.14, GNU readelf, pyelftools
0.33 and Capstone 5.0.7. The two input roots are fresh extractions
of pinned Rust compiler sections. This check does not recompile
the source probes.

```sh
set -e
p=research/work-items/RE-002-node115-tokio-h2-task-polls-link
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
