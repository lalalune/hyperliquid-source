# RE-002 · Tokio-adjacent queue and vector cleanup

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

| Complete FDE | Original equal | Prior equal | Final equal | Fields |
|---|---:|---:|---:|---:|
| 0x153e080..0x153e167 | 207 | 207 | 231 | 6 |
| 0x2e699c0..0x2e69a47 | 119 | 119 | 135 | 4 |
| 0x2e9a0c0..0x2e9a147 | 119 | 131 | 135 | 4 |
| 0x5b4b0a0..0x5b4b187 | 210 | 219 | 231 | 6 |

Two alloc Vec drops and two futures-channel queue drops in the Arc cleanup
families match 655 of 732 bytes before placement. Six previously established
fields account for another 21. Reapplying the rejected peer predictions
recreates both archived negative bodies, including the 11 and 2 mismatches.

Each vector has a seven-way relative dispatch. Two disjoint 90-byte
cleanup wrappers establish the partition of cases among four blocks.
Matching that partition to the original unlinked loop gives block offsets
137, 123, 80 and 48. A scan of aligned .rodata finds exactly one matching
table per function. Separate wrappers refer to the same local 333-byte
helper as each cleanup wrapper. Pairing nearby groups in address order
is a placement hypothesis checked against the complete bodies.

For each queue the preceding receiver and nearby pop_spin give the same
Arc slot in four independent instructions. The verifier checks the two
calls in next_message too. Other slots refer to the very same Arc function
but encode different displacements. No operands in the four measured
functions or their Arc callers select the predictions.

The independent verifier decodes the 20 fields with Capstone and recovers
every placed byte. Shifting each destination by eight gives 20 differences,
50 alternate destinations give another 131, and each single-bit change is
rejected. The checks establish neither concrete generic arguments nor
unique dependency versions.

## Offline replay

Run at repository root with Python 3.14, GNU readelf, pyelftools
0.33 and Capstone 5.0.7. The two input roots are fresh extractions
of pinned Rust compiler sections. This check does not recompile
the source probes.

```sh
set -e
p=research/work-items/RE-002-node115-tokio-queue-vector-drops-link
base=1cb55f3d6dc9184766bb40787419ca6ba5c223a8
for rep in a b; do
    old=$(mktemp -d)
    git show "$base:research/byte-windows.json" > "$old/windows.json"
    git archive "$base" \
        research/work-items/RE-002-i3929-sysroot-peer-relocations/comparison.json \
        research/work-items/RE-002-i3929-sysroot-peer-relocations/placed.bin \
        research/work-items/RE-002-i3929-sysroot-peer-relocations/rejected.bin \
        research/work-items/RE-002-i3929-zforks-vendor-peer-relocations/comparison.json \
        research/work-items/RE-002-i3929-zforks-vendor-peer-relocations/placed.bin \
        research/work-items/RE-002-i3929-zforks-vendor-peer-relocations/rejected.bin \
        research/work-items/RE-002-node115-rust-vendor-wave5-census/bodies.bin \
        research/work-items/RE-002-node115-rust-vendor-wave5-census/census.json \
        research/work-items/RE-002-node115-zforks-wave3-byte-matches/bodies.bin \
        research/work-items/RE-002-node115-zforks-wave3-byte-matches/records.json | tar -x -C "$old"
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
