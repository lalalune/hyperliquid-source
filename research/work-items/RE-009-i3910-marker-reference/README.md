# RE-009 #3910 · References in a native EVM checkpoint link

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static ELF analysis at `cc170c85c3ed64f37a30721dce4d9e42a4cc7a82`.
Only the fresh Rust and RocksDB fixture ran. All paths, keys and values were synthetic.

## Result

One ordinary link improves the [original audit](../RE-009-i3910-storage-reference-check/)
from **44 to 66 accepted references out of 77**. All 24 former `other` fields
now reach 19 matching functions, three matching FFI names and two Rust caller
locations in the expected file at different coordinates. Five fields in all
still have different source positions, and six reach mutable storage.
Only `0x1698c00` passes the original all-references test. No registry entry,
owner, coverage total or gate changes.

| Start | Inferred role | Bytes | Raw object equal | Raw ELF equal | Placed equal | Prior accepted | Now accepted |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `0x1692ca0` | Checkpoint one shard | 841 | 692 | 694 | 841 | 26/39 | 32/39 |
| `0x1692ff0` | Check EVM marker and collect properties | 560 | 482 | 482 | 560 | 11/21 | 18/21 |
| `0x1696b10` | Publish completion marker | 128 | 107 | 107 | 128 | 3/6 | 5/6 |
| `0x1698c00` | Replace a checkpoint through RocksDB | 264 | 220 | 229 | 264 | 4/11 | 11/11 |
| **Total** | | **1,793** | **1,501** | **1,512** | **1,793** | **44/77** | **66/77** |

[fields.tsv](fields.tsv) lists every destination, reference class, candidate
count and placement rule. [natural.json](natural.json) retains source object
bytes, linked bytes and destinations, the normalized unwind records,
candidate sets and disjoint layout predictions. The original classifier runs
unchanged on the actual post-ThinLTO objects of this executable. A separate
ELF check follows every original displacement through the GOT or PLT as
applicable, resolves its symbol or data, and checks the linked bytes of
compiled functions under their own relocation masks. In particular the
link contains two forms of RocksDB creation. The measured call actually
enters the 608-byte form.

## What the restored references do

- The hub formats the shard through [RocksDbShard](../../../src/node115-db/src/rocks_db.rs)
  and invokes the 264-byte checkpoint method. Both marker callers select
  the same 403-byte uppercase renderer and the 281-byte tracked writer.
  The 115-byte error helper formats the `ensure_dirs` diagnostic.
- The EVM caller checks the marker, reads the three property names and
  drops the collected map before calling the hub with selector 2. Both
  201-byte home formatting calls use the production `CheckpointHome::base`.
  Real `Databases` and `Properties` yield the 421-byte outer collector at
  `0x16941e0` and the 1,317-byte drop at `0x16957a0`. The former reaches
  bulk insertion at `0x1691e20` and stable sorting via `0x64e2090`.
  This is a different insertion path from the [four Arc maps](../RE-009-i3910-hub-link/).
- The actual rocksdb 0.21.0 wrappers at `0x1697060` and `0x1696e00`
  call `rocksdb_checkpoint_object_create` and `rocksdb_checkpoint_create`.
  The existing [sleep_retry](../RE-009-i3910-copy-file/overlay/sleep_retry.rs)
  supplies the 1,080-byte removal retry. The three destructor references
  name the registered `rocksdb_checkpoint_object_destroy` at `0x5d34370`.
  This is symbol evidence only. The fixture's C function is 68 bytes
  versus 80 in #115.
- The fixture uses the [metadata rechecks](../RE-009-node115-checkpoint-home-selection/markers.rs)
  and the [shell publication projection](../RE-009-i3910-storage-dec24-shell-files/harness/base/fu.rs).
  It retains the latter's provisional word and move implementations.
  This result covers the four callers only. It leaves transitive
  dependencies and exact native library identity open.

[fixture.rs](fixture.rs) writes a real key, replaces a stale shard,
retains an existing nonempty marker and verifies the frozen value with a
read-only reopen. Explicit copying then sees the updated value. It checks
all three shard markers, a parent-directory collision and failed checkpoint
creation over a file. The [maintained adapter](../../../src/node115-db/rocksdb-checkpoint/lib.rs)
skips the probe's completed height, produces a second height that the
probe skips, and yields the updated value on reopen. Neither this fixture
nor the code comparison exercises live chain state.

## Comparison and assumptions

[disassembly.log](disassembly.log) covers all 439 instructions. The
decoder independently reproduces the field offsets. The objects have
25 PC32, 24 PLT32 and 28 GOTPCREL fields of four bytes each. Four PC32
addends are +20, the rest are −4. All 1,485 non-field bytes agree.
The four FDE ranges, CFA programs including padding, normalized CIEs,
personality and exception tables agree from object to link and to #115.
The checker resolves the personality reference and parses LSDA pointers,
sites and actions with the existing unwind reader. This does not compare
the literal file locations of linked unwind records.

[predict.py](predict.py) overwrites all four code ranges with `0xcc`
before constructing the address finder, including its function index.
It uses the assigned root starts and sizes. The FDE inventory and
off-window bytes remain available. The disjoint predictions are written
before the separate full-image reference audit. No field is copied
from a measured body into the placement result.

| Rule | Fields | Basis or assumption |
| --- | ---: | --- |
| Unique | 52 | Single candidate under the existing code, data, GOT, native symbol and import rules |
| Once sibling | 10 | The unmeasured caller at `0x1696780` supplies the cell, state, vtable and standard library location |
| Restore, marker and diagnostic users | 4 | Two restore format sites, three independent publication sites and an external mkdir failure |
| Data adjacency | 4 | Error text follows the last property. The Debug table follows the hub location cluster |
| Source order | 3 | The unique contiguous hub cluster is assigned in directory, lookup and checkpoint failure order |
| Root assignments | 2 | The Rust functions call two of the already assigned root symbols |
| Receipt copy | 2 | The EVM open call at `0x2ad91b3` selects one of two matching 201-byte formatters |

The exterior sites extend [db-markers](../RE-009-i3910-db-markers/)
without its use of `0x1692ff0` as a witness. The selection of
`0x1692ab0` over `0x25d3e50` is a layout inference. The
[receipt path](../RE-009-i3910-native-receipt/) uses both, so equal
formatter semantics alone cannot decide the copy. The rule choices
benefit from earlier #115 observations. The 1,793 placed bytes are a
conditional reconstruction at this layout, distinct from natural
linker output and from the stricter reference classes.

The six mutable references use one 32-byte cell and its +24 state in
each ELF. Both cells have a single relative initializer and file state 3.
The fixture's initializer is a 46-byte thunk. The target's `0x1568de0`
is 2,364 bytes. The initializer behavior and runtime values remain open.

## Controls

- [untracked.json](untracked.json) disables only `#[track_caller]` on
  the writer. Both marker callers lose a seven-byte `lea rdx` and one
  relocation, giving 834 and 121 bytes. The otherwise unchanged
  560-byte EVM caller then fails the callee check at +0x15f.
- [calibrated.json](calibrated.json) is a **position-informed control**.
  [calibrate.py](calibrate.py) changes whitespace in a separate copy to
  reproduce the observed hub coordinates and `base/src/fu.rs:256:23`.
  Exactly five fields change from `position` to `location`, bringing
  this control to 71/77. The primary result uses the natural sources.
- [diagnostic.json](diagnostic.json) preserves an earlier rejected
  115-byte helper. Using an Anyhow-only error in the fixture reader
  specialized the I/O error drop. Two MOV opcodes at +0x46 and +0x5c
  differed from the expected LEAs. The boxed fixture error keeps a
  by-address drop. The fixture reader's type is a code-generation choice,
  with no claim that the original reader used this type.
- The replay rejects changes to object and linked code, unwind programs,
  each of the 77 target and 77 linked destinations and two wrong helper
  copies. The static replay uses the saved candidate sets and original
  classification records. Rebuilding reruns the symbol and callee searches.

## Replay

From the repository root with the #115 artifact present, Python 3.12,
NumPy and Capstone were used for the recorded run.

```bash
p=research/work-items/RE-009-i3910-marker-reference
(cd "$p" && sha256sum -c MANIFEST.sha256)
sha256sum -c "$p/PINNED.sha256"
python3 -B "$p/check.py" --self-test
```

For the full offline Linux x86-64 comparison use Rust 1.95.0, libclang,
a C/C++ compiler and the normal RocksDB and jemalloc build tools.
Use a fresh output path. The script builds the vendored RocksDB and
Snappy archives if no `NATIVE_LIB_DIR` is supplied. It uses the local
locked graph, ThinLTO, checked overflow and one build job.

```bash
set -eu
p=research/work-items/RE-009-i3910-marker-reference
d="$PWD/work/marker-reference-rebuild"
for mode in natural untracked calibrated; do
    bash "$p/build.sh" "$d" "$mode"
    python3 -B "$p/check.py" --folder "$d/results" \
        --binary "$d/target/release/marker-reference" --capture "$mode"
done
python3 -B "$p/check.py" --folder "$d/results" --self-test
```

[offline.log](offline.log) records the native archives, source digests,
executables and probe results. The measured run reused the two archives
built privately for this experiment in a separate Cargo target directory.
Its native-source staging was `7f21f18d2f99514a8d8d5c84635931ecb883bada`.
The RocksDB and librocksdb-sys trees are identical at the two pins.
The release probes used the later Rust graph. Linked addresses and file
hashes can depend on the checkout and toolchain paths.
