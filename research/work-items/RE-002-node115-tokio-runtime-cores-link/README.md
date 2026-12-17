# RE-002 · Wave 20 Tokio runtime drops

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

| Complete FDE | Original equal | Prior equal | Final equal | Fields |
|---|---:|---:|---:|---:|
| 0x15deec0..0x15defcc | 235 | 235 | 268 | 9 |
| 0x15df3c0..0x15df458 | 116 | 116 | 152 | 10 |
| 0x15dfca0..0x15dfd5b | 159 | 159 | 187 | 7 |
| 0x15e0a30..0x15e0abf | 107 | 107 | 143 | 9 |
| 0x243a180..0x243a23b | 160 | 184 | 187 | 7 |
| 0x243ab00..0x243ab8f | 108 | 132 | 143 | 9 |
| 0x26b56d0..0x26b578b | 160 | 184 | 187 | 7 |
| 0x26eae20..0x26eaebc | 120 | 120 | 156 | 9 |
| 0x29f2270..0x29f232b | 160 | 184 | 187 | 7 |
| 0x29f48d0..0x29f495f | 107 | 131 | 143 | 9 |
| 0x2abda90..0x2abdb28 | 114 | 146 | 152 | 10 |
| 0x2ac6f60..0x2ac6fef | 107 | 131 | 143 | 9 |

The [replay](rebuild.py) starts from the original Rust compiler
sections in [Wave 20 A](../RE-001-node115-wave20-unattributed-a-census/)
and [Wave 20 vendored](../RE-002-node115-wave20-vendored-deps-census/).
These twelve upgrades match all 2,048 bytes after 102 placements.
The original sections had 1,653 equal positions. All 44 previous
placements are reproduced, giving 1,829 equal positions before the
remaining 58 placements. The seven [collections peer](../RE-002-node115-collections-peer-relocations/)
partial images and seven earlier rejected full trials retain their
original file offsets, hashes and exact mismatch checks.

## Placement and limits

All twelve measured intervals are excluded from helper code
searches. The 268-byte BlockingPool drop at 0x5cf8640 supplies the
external calls and a next-aligned cleanup rule. Matching EnterGuard
and optional Handle bodies against 0x5cdd3c0 and 0x5cdd440 yields
five and seven possible destination FDEs. Each EnterRuntimeGuard
uses the nearest matching EnterGuard, which identifies the optional
Handle via its +109 call. The slot for the Drop method is the unique
relative relocation to 0x5ce4c40.

The four driver drops select the nearest of five 30-byte helpers
with the same release path as 0x5ce8560. A distinct 205-byte
driver candidate has both Arc slots, the imported close slot,
three deallocation calls and the unwind destination. The four
boxed Core drops and one AtomicCell drop use the nearest driver
and nearest registered 389-byte VecDeque. These assignments are
inferences from neighboring FDEs, the compiler templates and the
prior catalogue. They do not identify a unique compiler build or
crate version. No transitive helper or full-node claim is made.

[Verification](verify.py) checks complete FDE bounds and every
field independently with Capstone. It rejects 102 shifted fields,
326 alternative placements and 2,048 one-bit corruptions.
All comparisons are unmasked.

## Offline replay

Run at repository root with Python 3.14, GNU readelf, pyelftools
0.33 and Capstone 5.0.7. The two input roots are fresh extractions
of pinned rebuilds. This check does not recompile the dependency
censuses.

```sh
set -e
p=research/work-items/RE-002-node115-tokio-runtime-cores-link
base=90e0963d5bc14d6950d6cc3f4abd5d0ef5c54b24
for rep in a b; do
    old=$(mktemp -d)
    git show "$base:research/byte-windows.json" > "$old/windows.json"
    git archive "$base" \
        research/work-items/RE-001-node115-wave20-unattributed-a-census/bodies.bin \
        research/work-items/RE-001-node115-wave20-unattributed-a-census/windows.json \
        research/work-items/RE-002-node115-wave20-vendored-deps-census/bodies.bin \
        research/work-items/RE-002-node115-wave20-vendored-deps-census/windows.json \
        research/work-items/RE-002-node115-collections-peer-relocations/placed.bin \
        research/work-items/RE-002-node115-collections-peer-relocations/rejected.bin \
        research/work-items/RE-002-node115-collections-peer-relocations/comparison.json | tar -x -C "$old"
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

## Wave 20 replay

Registering these twelve RE-002 functions blocked `consolidate.py --verify`
with `registered Wave-20 windows differ from the merge plan`. The plan
still emitted seven partially placed peer candidates and five original
compiler members. The replay now checks both packet digests and each
prior body before applying the twelve placements. It retains the
intermediate comparisons and unlinked member hashes for later replay.
