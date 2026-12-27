# RE-008 #3926 · Unjailed stake vector at 0x5b7fca0

Node #115, Linux x86-64, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `e558ef9e57044b574eaedf34351c5647cdc0fb97`. All addresses are ELF VAs.

The [validator row study](../RE-008-node115-consensus-row-collects/README.md)
left `[0x5b7fca0, 0x5b7fe7e)` open because Rust inlined the search.
The [find_map study](../RE-008-i3926-unjailed-stake-find-map/README.md)
registered that search at `0x543ec80` and traced the collector to
`node/src/consensus/validator_set.rs`. The [driver](check.py) checks the
single direct call at `0x595ccfb` in `0x595cb30`. The emitted collector
has the [alloc inventory](../RE-002-node115-alloc-reference-inventory/inventory.tsv)
raw prefix `0f2cc960a7`.

The compared symbol is the custom `collect_stakes` function. It contains
the vector collection loop specialized for this iterator. This window
follows the consensus attribution of the find_map study and the sibling
row collector at `0x5acbdf0` with the same caller. Both are registered
without a separate dependency tag.

## Iteration and layout

The [probe](probe.rs) adapts SmallMapIter and the address predicate
from the [search harness](../RE-008-i3926-unjailed-stake-find-map/src/main.rs).
The iterator has 72 bytes of map state and a set reference at offset 72.
The two calls at `0x5b7fcc0` and `0x5b7fdb2` both reach the same search.
The first successful row starts a 128-byte allocation for four rows.
The loop uses the copied iterator state and grows the vector with
alignment 8 and stride 32. A companion collection of address references
keeps the full unwind padding reproducible.

The search in this probe is 438 bytes against 455 in the registered
function. Its role here is to supply the call ABI. The reserve helper
at `0x5963a10` is independently reproduced in this build, with 132/142
raw bytes, 130/130 outside relocation fields and equal unwind data.
Both helpers remain outside the new window.

## Comparison and controls

The compiler function and FDE at `0x13c1070` cover 478 bytes. Their
CIE, CFA program, personality and all three LSDA entries at `0x3f885c`
agree. [records.json](records.json) includes source hashes, raw bodies,
relocations, helper sizes, controls and unwind records.

| Stage | Equal bytes |
|---|---:|
| Raw object | 454 / 478 |
| Outside seven four-byte RELA fields | 450 / 450 |
| [Placed collector](placed.bin), no mask | 478 / 478 |

The driver checks the caller, search and reserve by FDE extent and
body hash. It verifies the GOT entries and the four PLT32 and three
GOTPCREL fields by role, kind, addend and position. Only those fields
are written using destination plus addend minus field VA. The addresses
in [offline.log](offline.log) are observed bindings. No link layout
prediction is claimed.

| Single variation | Collector length |
|---|---:|
| Return the search result directly instead of unpacking and rebuilding Some | 408 |
| Restore the default LLVM loop rotation limit | 530 |
| Use a 16-byte key and 24-byte row | 468 |
| Use a 24-byte key and keep a 32-byte row | 478 |

The last variation reproduces the same collector, including unwind
data, with a different search body. The collector determines the row
stride. Evidence for the 20-byte address comes from the registered
search and the validator set caller. The source names, way of
expressing the Option conversion and compiler flags are modeling choices.

## Replay from the repository root

Use the pinned image, Python 3.14 and Rust 1.95.0 for
x86_64-unknown-linux-gnu. The driver builds the unchanged
[allocator shim](../RE-002-i11390-sysroot-dec25-w1/harness/jem_shim.rs)
as an rlib, then emits application objects using edition 2021,
opt-level 3, overflow checks, PIE relocation model, three codegen
units, ThinLTO and `-Cllvm-args=-rotation-max-header-size=0`. It
repeats the build and compiles the four variations. Neither the
node nor the probe is executed.

```sh
p=research/work-items/RE-008-i3926-unjailed-stake-vec-5b7fca0
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
python3 -B "$p/check.py" | diff -u "$p/offline.log" -
python3 -B -m unittest discover -s tests -p test_unjailed_stake_vec_5b7fca0_115.py
python3 tools/byte_window_overlaps.py
```

The tests use the recorded objects without Rust. They check the shard
and all four variations, perturb every byte and binding, corrupt RELA
and unwind records and independently mutate the reserve helper.
