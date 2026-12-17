# RE-002 · Hyper H2Upgraded asynchronous reads

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

| Complete FDE | Original equal | Final equal | Fields |
|---|---:|---:|---:|
| 0x14e3a10..0x14e3ed1 | 1140 | 1217 | 20 |
| 0x175dac0..0x175df81 | 1140 | 1217 | 20 |
| 0x2a1a6e0..0x2a1aba1 | 1137 | 1217 | 20 |

Three 1,217-byte Rust bodies from the Hyper fork census share a raw
compiler section. These placements include two previous 15-field
partial reconstructions. The raw total is 3,417/3,651. The prior
state agrees at 3,534 positions.

An external 1,223-byte poll and disjoint h2 callers anchor the stream
calls. Existing panic helpers and the I/O error slots supply the
common tail. The ordered source records at hyper-fork/src/proto/h2/mod.rs
line 329 identify three layout groups. Within each group, the nearest
preceding bytes advance and Tokio read buffer locations provide the two
associated diagnostics. In the first two groups the nearest preceding
registered unsigned Debug helper of the right extent supplies the
formatter. The second also has an external diagnostic caller. The
1,223-byte poll independently anchors the third formatter. Ordering,
proximity, and selected source identities are inferences. No held FDE
is read as a source of predictions.

Both prior rejected peer trials are replayed from the first group's
predictions and retained separately. The verifier checks each signed
field, earlier body, rejected trial and destination. All 60 one-field
shifts are rejected with 64 differences. The 204 competing placements
produce 474 differences. All 3,651 one-bit substitutions fail. Only
the three complete FDEs count. This result excludes their callees,
tables, external strings and unresolved type parameters.

## Offline replay

Run at repository root with Python 3.14, GNU readelf, pyelftools
0.33 and Capstone 5.0.7. The two input roots are fresh extractions
of pinned Rust compiler sections. This check does not recompile
the source probes.

```sh
set -e
p=research/work-items/RE-002-node115-tokio-hyper-h2-reads-link
base=1cb55f3d6dc9184766bb40787419ca6ba5c223a8
for rep in a b; do
    old=$(mktemp -d)
    git show "$base:research/byte-windows.json" > "$old/windows.json"
    git archive "$base" \
        research/work-items/RE-002-node115-zforks-wave3-byte-matches/bodies.bin \
        research/work-items/RE-002-node115-zforks-wave3-byte-matches/records.json \
        research/work-items/RE-002-i3929-zforks-vendor-peer-relocations/placed.bin \
        research/work-items/RE-002-i3929-zforks-vendor-peer-relocations/comparison.json \
        research/work-items/RE-002-i3929-zforks-vendor-peer-relocations/rejected.bin | tar -x -C "$old"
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
