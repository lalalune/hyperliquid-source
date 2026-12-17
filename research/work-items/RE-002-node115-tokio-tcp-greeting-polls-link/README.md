# RE-002 · TCP greeting and timed-write polls

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

| Complete FDE | Original equal | Final equal | Fields |
|---|---:|---:|---:|
| 0x232b860..0x232b9a9 | 299 | 329 | 8 |
| 0x2b79e30..0x2b7a0a3 | 550 | 627 | 20 |
| 0x2b7a140..0x2b7a28e | 281 | 334 | 14 |
| 0x5823750..0x5823892 | 296 | 322 | 8 |
| 0x58238a0..0x58239e2 | 296 | 322 | 8 |
| 0x5ab6ce0..0x5ab6deb | 230 | 267 | 11 |

The five upgrades retain the original unlinked RE-012 async-greeting,
greeting-write and chunk-write bodies, source offsets and relocations. The
extra 0x5823750 occurrence uses the same Rust section as 0x58238a0.
The observed layout does not establish its concrete payload type.

For each of the three encoder wrappers, the two helper FDE lengths and
16-byte alignment identify a unique adjacent pair. For each poll, the
dispatch block of the original Rust section fixes the first case at
13 bytes after the first relocation offset. Searching aligned .rodata
displacements for that case and three further distinct in-range branches
selects one table. The verifier requires four instruction boundaries.
Graded bodies are excluded as sources throughout placement. Existing
listener and client caller references supply the frame polls, drops and
error path. The remaining panic-site records match file path, line,
column and data cluster. The last write.rs cluster is selected for the
client poll. The role assignments and occurrence choices are inferences.
External callee bytes, tables and source records are outside the count.

Across 2,201 positions the unlinked objects agree on 1,952. Placing 69
signed fields yields complete equality. Shifting one field at a time
by eight changes 74 positions across 69 controls. The 128 competing
placements produce 246 differences in total. Single-bit substitutions
at each of 2,201 offsets are rejected.

## Offline replay

Run at repository root with Python 3.14, GNU readelf, pyelftools
0.33 and Capstone 5.0.7. The two input roots are fresh extractions
of pinned Rust compiler sections. This check does not recompile
the source probes.

```sh
set -e
p=research/work-items/RE-002-node115-tokio-tcp-greeting-polls-link
base=1cb55f3d6dc9184766bb40787419ca6ba5c223a8
for rep in a b; do
    old=$(mktemp -d)
    git show "$base:research/byte-windows.json" > "$old/windows.json"
    git archive "$base" \
        research/work-items/RE-012-node115-async-greeting/rebuilt.hex \
        research/work-items/RE-012-node115-async-greeting/records.json \
        research/work-items/RE-012-node115-greeting-write/rebuilt.hex \
        research/work-items/RE-012-node115-greeting-write/records.json \
        research/work-items/RE-012-node115-chunk-write/rebuilt.hex \
        research/work-items/RE-012-node115-chunk-write/records.json | tar -x -C "$old"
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
