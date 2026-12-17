# RE-002 #3929 · BTree removal at 0x26dfaf0

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The original [wave 3 comparison](../census.json) for
`node115-i3929-hse3-26dfaf0` differs at offsets 115 and 116 outside
12 recorded relocation fields. Both bytes belong to the displacement
of the same eight-byte store. The [replay](replay.py) preserves that
negative comparison and tests a separate rust-alloc layout candidate.
The registry, 247 original comparisons and gate totals are unchanged.

## Observations

The complete .eh_frame FDE spans [0x26dfaf0, 0x26dfbe0). On the root
shrink path, 0x26dfb4f loads the first child at +0x5e8. The caller
installs it as the root, decrements the height, clears the qword at
child +0x2c0 at 0x26dfb60 and frees the 0x648-byte old internal node.

The direct callee at 0x1d604d0 follows +0x2c0 in its upward traversal
at 0x1d60648. Instructions at 0x1d6065c–0x1d60678 multiply the index
by 64 and read four consecutive 16-byte blocks. The second index
is nine times the same index, scaled by eight. The second array
begins at +0x2c8 and the last eight-byte load is at +0x308.
Eleven 64-byte elements end at +0x2c0, the parent slot occupies
eight bytes, and eleven 72-byte elements end at +0x5e0. The two
16-bit fields at +0x5e0 and +0x5e2 and the 12 child pointers
starting at +0x5e8 fit the observed allocation. This supports the
parent-link interpretation and a 64/72-byte layout.

## Compiler comparisons

The [probe](probe.rs) builds three independent variants. Each emits
a complete 240-byte OccupiedEntry::remove_kv section. Its ELF RELA
tuples agree exactly with the old census on offset, type, width and
addend. No store or cleanup argument is a relocation.

| Variant | Equal outside relocations | Remaining offsets |
| --- | ---: | --- |
| String key, 112-byte value, reproduces original body hash | 190/192 | 115, 116 (+0x4d0) |
| 64-byte key, 72-byte value, value-only cleanup | 191/192 | 220 (rsp+0x48) |
| Same sizes, pair cleanup | 192/192 | none |

The last two builds emit the same tracking helper. A potentially
unwinding destructor on both probe elements produces a call with the
pair base at rsp+8. This establishes one working caller ABI. The
concrete Rust types and which target elements need cleanup remain open.

## Placement and controls

The pair's +40 relocation names a compiler helper with two existing
[tracking placements](../../RE-002-node115-btree-tracking-layouts/linked-comparison.json).
Both complete 925-byte FDEs reproduce from the object and the earlier
leaf predictions. The [map removal rule](../../RE-002-node115-btree-map-remove-link/README.md)
selects 0x1d604d0 in the preceding 16 MiB. Choosing 0x4d36080 instead
fails at all four bytes of the call operand. Twenty other witness FDEs
within 64 KiB agree on both Rust Locations and the assertion string.
The replay excludes 0x26dfaf0 from that vote, checks each witness
address and digest, and reads the corresponding compiler payloads.
The [clone report](../../RE-002-node115-btree-clone-link/linked-comparison.json)
supplies fixed import, allocator and panic bindings.

Placing 11 fields gives **236/240 raw-equal bytes**. Adding eight
to each predicted binding in isolation fails all 11 controls.
Offsets 222–225 still differ. The target calls the 115-byte cleanup
FDE at 0x26ad1e0, which reads +0x68 from its argument. The probe
uses a synthetic pair destructor. The replay leaves its PLT32 field
unresolved. No cleanup identity, first-party ownership, additional
coverage or whole-node equivalence is claimed.

## Offline replay

Run from the repository root with rustc 1.95.0, cached locked Cargo
dependencies and pyelftools (tested with 0.33). Choose a fresh build
directory. The [build](build.sh) uses the existing wave 2 allocator
manifest, optimization level 3, PIC, ThinLTO, 16 codegen units and
overflow checks off, as in the tracking study. Neither the probe nor the captured executable runs.

```sh
p=research/work-items/RE-002-i3929-harness-same-extent-wave3/remove-kv-26dfaf0
d=work/remove-kv-26dfaf0
(cd "$p" && sha256sum -c MANIFEST.sha256)
CARGO_BUILD_JOBS=4 sh "$p/build.sh" "$d"
python3 -B "$p/replay.py" "$d" > "$d/comparison.json"
cmp "$p/comparison.json" "$d/comparison.json"
PYTHONPATH=$PWD:$PWD/tools:$PWD/tests python3 -B -m unittest -v \
  test_audit_i3929_harness_same_extent_wave3_115 test_sysroot_residual_census_115
```

[Comparison output](comparison.json) includes all raw mismatches.
[Offline checks](offline.log) retain the build and tests. Rust sysroot
[copyright](../../RE-002-node115-std-census/rust-COPYRIGHT) and
[MIT terms](../../RE-002-node115-std-census/rust-LICENSE-MIT) apply.
