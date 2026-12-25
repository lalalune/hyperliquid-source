# RE-009 #3910 · Six shard routers and their Rust referents

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The input tree is `cc170c85c3ed64f37a30721dce4d9e42a4cc7a82`.
Addresses are ELF virtual addresses. Offsets start at the function entry.

**The rebuilt Rust projection resolves all 30 differences** in these six
[reference audit](../RE-009-i3910-storage-reference-check/) windows.
The unchanged classifier accepts 174 of 222 fields, up from 144.
[Six review records](review.json) preserve its output. The other 48
references still name writable cells. Each router remains outside the
audit's all-fields criterion. The [shard placement](../RE-009-i3910-shard-placement/)
already counts these six spans. No registry or gate change is proposed.

| Router | +0xdc prefix table | +0x39f Location | +0x40e tree release | Entry bytes |
|---|---|---|---|---:|
| 0x3d4c7c0 | 0x6479df0 | 0x646e350 | 0x3934540 | 48 |
| 0x3d4cbe0 | 0x6479df0 | 0x646e350 | 0x392e6b0 | 36 |
| 0x3d4d000 | 0x6479df0 | 0x646e350 | 0x392dd50 | 72 |
| 0x57c58d0 | 0x64b1038 | 0x649d960 | 0x524a160 | 48 |
| 0x57c5cf0 | 0x64b1038 | 0x649d960 | 0x5246b60 | 32 |
| 0x57c6110 | 0x64b1038 | 0x649d960 | 0x524a160 | 48 |

All six use **+0x255** to open a daily stream via GOT 0x64e0f98 →
0x1546700 and **+0x268** to switch to hourly via GOT 0x64e0fa0 →
0x1546000. See [operands and disjoint witnesses](comparison.json).

## One ordinary Rust link

[project.py](project.py) combines the earlier router, [tree exercise](../RE-009-node115-pending-tree-release/),
[open](../RE-001-node115-foundation-daily-liner/open/) and
[hourly](../RE-001-node115-foundation-daily-liner/hourly/) Rust sources
in a temporary workspace. It uses the registration retry crate's allocator,
vendored rand 0.8.5 and Chrono 0.4.38, parking_lot 0.12.5 shared with
dir-lifetime, the base record writer and the existing private removal
helper. [Cargo.lock](Cargo.lock) fixes this probe's graph.

* The two-byte prefixes come from `DbKind::ALL` and `prefix_bytes()`.
  The 29 constant pairs form a single 58-byte pool. One compiler pointer
  per pair names that pool with offsets 0, 2, …, 56. This lets the original
  classifier compare a whole run. Its search for a constant stops at 200
  matches, and many individual two-byte strings have more occurrences.
  The independent check also verifies every RELATIVE slot in both tables.
* The first integrated build kept address-taken drop functions only in
  the outer crate. The writer bodies measured 865 and 835 bytes. Retaining
  those entries in the writer unit reproduces both complete unlinked
  sections of 874 and 883 bytes, including the stream presence test and
  I/O error path. Each has just one matching #115 FDE outside its own
  relocations, 750/750 and 771/771 comparable bytes. The earlier probe
  produced identical unlinked router bytes and still failed on 18 fields.
* The harness adopts the recovered `db/src/db_hub.rs:51:18` index
  coordinate. The two data placements follow independently referenced
  `25:38` records in their respective pools. The source layout is modeled.
* The fixture includes insertion, replacement, optional and bare tree
  drops for four entry widths. All four 849-byte specializations now
  link from the generic route. The key and value arrays give size
  witnesses. Their types are not determined.

[export.py](export.py) reads the post-ThinLTO objects and the linked PIE.
It follows the five fields of each of the four compiler functions in the
PIE, checks all 29 prefix pointers, both named writer functions, the file
and coordinate, and the exact tree function selected by each direct
call. It compares complete linked functions outside compiler fields.
[compiler.json](compiler.json) preserves unlinked sections and RELAs.
The object-local CIE distance is checked against the object's CIE and
set to zero in this record. The [two clean Linux builds](build.log)
have different full PIE hashes and identical compiler and review records.
The log includes warning summaries and linked addresses. Neither the
test executable nor any captured code was run.

## Predicting without the RPC constructor

[predict.py](predict.py) overwrites the six routers, their FDEs and
LSDAs, and all 326 bytes at 0x5b57a00 twice, using zero and 0xcc. Its
reader refuses these ranges. Both runs agree before prior placements
or classifier records are read. The unwind directory and six known
addresses remain available. This is a retrospective test on one image.

* A separate caller at 0x1545d20 uses the two writer slots at +173 and
  +192 decimal. The [earlier rules](../RE-009-i3910-shard-placement/replay.py)
  recover the two prefix and Debug pools, neighboring Locations and
  same-unit table destructors. That last choice uses locality.
* The EVM builder at 0x38c2690 supplies three calls and their separate
  consumers. Normal and unwind edges agree on the tree. The outer
  caller at 0x51cf360 supplies kind 23 at 0x51d04e1. Five disjoint
  archive owners release two equal-width trees followed by a shorter
  one. Two cleanup sites in 0x5b0de90 identify three
  releases with a shared writer. Two use the identical 48-byte tree
  and one the 32-byte tree. Applying that layout to this family leaves
  **0x57c58d0 and 0x57c6110 unordered**. Neither one's transaction versus
  block-number role is assigned. This inference depends on the common
  archive layout. The [constructor ordering question](../RE-009-i3910-constructor-order/)
  remains open.
* [review.py](review.py) runs the original classifier over all 24
  router and width combinations. The independently inferred width
  selects each row by its compiled drop digest. The classifier's best
  rows agree. Its scoring step reads the six target bodies.
* Each route has 18 PC32, 16 GOTPCREL and 3 PLT32 fields. The two
  families agree on 912 and 942 of 1,056 bytes before placement,
  respectively, and on all 908 bytes outside the fields. The calculated
  `S + A - P` values reproduce [6,336/6,336 bytes](placed.bin) without
  masks. Working backwards from the next external FDE and LSDA gives
  all 504 frame and 408 exception bytes. The [Linux replay](linux.log)
  rejects one-bit changes at all 7,248 positions, 36 shifted extents,
  540 alternate targets and 30 corrupted reference records.

The 48 cell references comprise seven build-mode uses and one configuration
use per route. The file-backed addresses and initial lock states match.
The runtime values, all transitive callees, the original crate graph,
production link order and whole-node identity remain open.

## Offline checks

Use the stated input tree with this packet present. The Linux replay
used one low-priority job on an existing Boat host. Its base checkout
`9eea34cf5015d8a1707e4c6096dbd29160cc1e22` was supplemented with the
earlier shard packet from the input tree. The 77 [pins](PINNED.sha256)
and all 280 distinct `src/` files in the fresh Rust dependency list
were checked against the input tree. Static replay needs the captured
node as data, Python 3.12, NumPy, Capstone 5.0.7 and pyelftools 0.33.
The optional builds need x86-64 Linux, Rust 1.95.0, the locked caches
and C build tools for jemalloc. Use a scratch path without spaces.

```sh
set -eu
p=research/work-items/RE-009-i3910-router-reference
export OPENBLAS_NUM_THREADS=1 OMP_NUM_THREADS=1
(cd "$p" && sha256sum -c MANIFEST.sha256)
sha256sum -c "$p/PINNED.sha256"
python3 -B "$p/check_router.py"

d=$(mktemp -d work/router-reference.XXXXXXXX)
for run in first second
do
    nice -n 17 bash "$p/build.sh" "$d/$run"
    python3 -B "$p/export.py" "$d/$run" >"$d/$run.json"
    cmp "$p/compiler.json" "$d/$run.json"
    python3 -B "$p/predict.py" "$d/$run.json" "$d/$run-check"
    cmp "$p/placed.bin" "$d/$run-check/placed.bin"
    cmp "$p/comparison.json" "$d/$run-check/comparison.json"
    python3 -B "$p/review.py" "$d/$run/objects" "$d/$run-review.json"
    cmp "$p/review.json" "$d/$run-review.json"
done
```
