# RE-002 #11390 · Collecting values from an owning L1Map iterator

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `e558ef9e57044b574eaedf34351c5647cdc0fb97`. Addresses below are ELF
virtual addresses. The [inventory](../RE-002-node115-alloc-reference-inventory/inventory.tsv)
identifies one caller in `0x44770f0`. The direct call at `0x44771f8`
selects `0x3d73430..0x3d73cf1` (end exclusive). This is the exchange
component's instantiation of a rust-alloc generic, like the
[adjacent flattening step](../RE-002-node115-alloc-p04-funding-record-flatten/README.md).

The [Rust probe](probe.rs) reproduces the full **2,241-byte** collector
with five codegen units. Changing only that count to sixteen emits
2,192 bytes. The smaller function loads ring capacity again after
the element drops. The matching build loads it before testing length
at `0x3d73636`. Register spills and the stack reservation also change
from 0xf8 to 0x108. Replacing each inner 72-byte payload with a 64-byte
payload emits 2,215 bytes even though the outer layout still passes
all four compile-time assertions.

## Observations and interpretation

* At `0x3d73447`, tag 2 selects ring iteration. The ring stride is
  104 bytes and the value begins at +24. In the tree case
  `0x3d73558` calls `dying_next` and indexes values at stride 80.
* The first value contains a vector at +0 and an optional tail at
  +32. A word equal to 2 there signals exhaustion in the outer
  iterator. The iterator's remaining count is at +32 in the ring
  and +64 in the tree. The allocation uses at least four values.
* At `0x3d73822` the code starts copying the 72-byte iterator state
  for the extension loop. The second ring and tree paths again
  skip the key. During cleanup, `0x3d73ca0` drops that iterator
  and `0x3d73cad` drops the partly filled vector.

The model uses a 20-byte key and maps owned pairs to their values.
The [earlier destructor](../RE-010-i3912-l1map-iterator-drops/README.md)
and the 80-byte outer layout from the flattening step informed these
choices. The exact application type names and original adapter syntax
remain unknown. Two function pointers keep the ring and tree cleanup
paths available for comparison. Five units is an empirical reproducer.
The original build profile remains unknown.

## Static evidence

[records.json](records.json) preserves raw object bodies, their hashes,
RELA entries, normalized CIE and CFA bytes, LSDA and both controls.
Only local LLVM and anonymous symbol suffixes are normalized in names.
The collector has 2,142 equal raw bytes and all 2,137 bytes outside
26 four-byte fields agree. FDE `0x126095c` has the exact 2,241-byte extent.
The CIE, CFA program, personality and all fourteen call-site records
in the LSDA at `0x30743c` match through the repository's unwind reader.

Four previously registered destinations also match in the same build.
Each comparison checks its whole extent outside object relocations and
compares the unwind data. No additional credit is requested for them.

| Destination | Role | Raw equal | RELA fields |
|---|---|---:|---:|
| `0x3907410` | B-tree dying_next | 906/938 | 8 |
| `0x43bd910` | RawVec reserve | 130/142 | 3 |
| `0x3d913d0` | owning iterator cleanup | 401/425 | 6 |
| `0x3d8c2e0` | vector cleanup | 124/132 | 2 |

[check.py](check.py) binds the collector's PLT32 calls by object symbol
to those helpers and `_Unwind_Resume` at `0x63f0a50`. The GOTPCREL
bindings use the observed malloc, sdallocx, allocation error and panic
slots. The reader checks the corresponding slot contents. All bindings
are explicit inputs to placement. Each field is computed as destination
minus four minus field VA. The [result](placed.bin) matches all 2,241
bytes without a mask. This comparison depends on observed link addresses.
The helpers' own relocation closures and final ELF linkage remain open.

## Reproduce

From repository root with the pinned image, Python 3.14.5 and rustc
1.95.0 for x86_64-unknown-linux-gnu. The driver uses edition 2021,
opt-level 3, overflow checks, ThinLTO and v0 symbols. It builds the
[existing allocator model](../RE-002-i11390-sysroot-dec25-w1/harness/jem_shim.rs)
as an rlib and requests objects only. Neither the probe nor node is run.

```sh
p=research/work-items/RE-002-i11390-ring-values-3d73430
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
python3 -B "$p/check.py" | diff -u "$p/offline.log" -
python3 -B -m unittest discover -s tests -p test_ring_values_3d73430_115.py
python3 tools/byte_window_overlaps.py
```

The driver compares two independent builds, then the two controls.
[offline.log](offline.log) lists each placed operand. The compiler-free
tests perturb every byte, shift every binding, corrupt relocation
metadata and alter CIE, CFA and LSDA records. This adds a single
dependency comparison and changes no acceptance gate.
