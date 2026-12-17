# RE-002 · Recursive entries reached by sibling operations

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Five additional registered Rust alloc recursive entries retain
compiler relocations. Recheck two Rust 1.95.0 ThinLTO sections with
the same hashes as those [original sources](source-code.bin).
Raw equality rises from 16,360 bytes to 17,432 of 17,432
[linked bytes](linked-code.bin) without a mask.

## Placement evidence

The [replay](rebuild.py) excludes the five measured FDEs from
the witness reader and caller census. Each has one direct caller
with one recorded outer dispatcher. Require complete disassembly
of each caller and dispatcher.

* Four entry callers cover either 327 or 369 bytes. Verify the
  compiler sections from [L1Map pairs](../RE-001-node115-l1map-pairs/README.md)
  and identify separate 289- or 296-byte queue operations on the
  same dispatcher by their complete unplaced section and fields.
  The first destructor of each tree entry agrees with the queue's
  destructor. Use that 139-byte function for each of the seven
  recursive cleanup calls.
* At `0x163c5a0`, the separate 364-byte caller is the
  [Wave 5](../RE-002-node115-rust-vendor-wave5-census/README.md)
  or_insert at `0x166daf0`. Check its historical source, target
  and relocation table. Three separate direct calls reach one
  271-byte cleanup. Use that cleanup for this same recursive code
  layout. The source type behind this destructor alias is unresolved.
* The first attempt applied the L1Map data spacing to or_insert
  and failed the Location block check. In this region all eight
  records are contiguous around the caller's Location, without
  the two intervening records in the L1Map regions. Check unique
  source payloads, paths, the full block and companion literal
  ranks. Read shared allocator, panic and memory bindings from
  disjoint entry witnesses and the earlier sysroot anchor table.

## Verification

Link all five predictions before comparing any measured body.
Apply 172 GOTPCREL, 65 PC32 and 40 PLT32 fields. Every one-byte shift
fails. The [report](linked-comparison.json) records all 277 individual
field perturbations by eight, which fail in 282 bytes combined.
Verify the unwind profiles including 660 LSDA bytes.

```sh
p=research/work-items/RE-002-node115-btree-recursive-siblings-link
CARGO_BUILD_JOBS=2 python3 -B "$p/rebuild.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Two saved object sets reproduced the three hashes with `--objects`.
Separate checks rebuilt each field and verified IDs, historical
source and target hashes and witness exclusion. The two focused
collection tests passed. This covers five recursive FDEs only.
No captured executable was run.
