# RE-002 · alloc-p04: rayon `Vec::par_extend` and `collect_with_consumer`

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Observations (from #115 bytes)

* Three 12-byte functions on the rust-alloc-p04 list, 0x3d9c4b0, 0x3d9ce60 and 0x3d9d160, are
  `mov rdx,rsi; mov rsi,[rsi+8]; jmp X`. The part list labelled them `in_place_collect` after a neighbour;
  that label is wrong. Each one jumps to a 418-452-byte body (0x4301b30, 0x4301e90, 0x4301ce0) that reserves
  `len` more elements, asserts `capacity - start >= len` (location `z_vendor/rayon/src/iter/collect/consumer.rs:18:9`),
  calls `bridge_producer_consumer::helper`, and panics with `expected {} total writes, but got {}`
  (`z_vendor/rayon/src/iter/collect/mod.rs:100:5`). That is rayon 1.10.0 `collect_with_consumer`, and the
  thunks are `<Vec<T> as ParallelExtend<T>>::par_extend` for an iterator whose length is the word at +8.
* The callers build `Vec::new()` on the stack and pass a 0x28- or 0x18-byte iterator (a slice plus a closure of
  three words or one reference), which is rayon `collect_extended` (`FromParallelIterator for Vec<T>`).
* Element layouts read from the bodies and their CollectResult drops: 0x4301b30 strides 40 bytes and its unwind
  pad calls 0x37bd940, which drops a BTreeMap at +0x10 of each row; 0x4301ce0 strides 112 bytes, align 16
  (dangling pointer 0x10), drop 0x37bd9c0 (enum with a no-drop variant 0x1a2); 0x4301e90 strides 24 bytes and
  calls its CollectResult drop 0x37bda40 out of line even on the normal path (each row is a Vec of 112-byte rows).
* `current_num_threads` is inlined into all three (TLS read through the accessor 0x5bbd780, then
  `Registry.thread_infos.len()` at +0x208).

## Implementation

`src/bin/rayon_extend.rs` collects three `par_iter().map(..)` chains with stand-in element types of those
layouts (`E40`, `E112`, `Vec<H112>`; H112 has a larger drop than E112, as #115 has two different 112-byte row
drops). The stand-in types are not the #115 types; only their size, alignment and drop shape are claimed.
Build: rustc 1.95.0, ThinLTO, `codegen-units = 10`, tikv-jemallocator 0.6.0, rayon 1.10.0 / rayon-core 1.12.1
(`Cargo.lock`). `rebuild.py` reuses the object scan and comparison of RE-001-node115-alt-l1map-ops / -rows and adds
a rule for rayon panic locations (same file, line and column under `z_vendor/rayon/`) and a pass that pairs each
par_extend with the collect_with_consumer it jumps to.

## Result

`records.json`, `bodies.bin`: 3 #115 FDEs equal the compiled functions outside 3 relocation fields, 36 bytes. They are not registered from this packet: RE-002-node115-rayon-par-extend registered the same three thunks first, from its own compiled build, and this packet claims no window (test). It stays as the rebuild module RE-002-node115-alloc-p04-collect16 loads.

| kind | windows | bytes |
|---|---|---|
| par_extend (0x3d9c4b0, 0x3d9ce60, 0x3d9d160) | 3 | 36 |

The three collect_with_consumer bodies (0x4301b30, 0x4301ce0, 0x4301e90, 1,302 bytes) were registered meanwhile by
RE-002-i3912-rayon-collect, and three drops this build also finds by other packets (StackJob drops 0x3d05af0 and 0x3f36520 by
stackjob-collect-pair, JobResult drop 0x3cef670 by p06-rayon-jobresult-drop), and three further drops it equals (0x36d9c30, 0x3d02130, 0x3f335d0, 693 bytes) by RE-001-i3929-interior-span-dispatch and RE-001-i3929-paired-box-offsets; none of them is credited here. This build equals the three collect bodies as well: the discovery step pairs
each par_extend with the built collect_with_consumer of its own element type only after that body compares equal
to the #115 function at the jump destination (`rebuild.py`), and the test checks the three pairs.
Relocation fields are compared through their destinations: every call, jump and GOT slot resolves consistently,
and no packet symbol stands for two #115 functions (test). Exception tables and referenced constants are equal.
The windows are vendored-crate code (`dependency: vendored-crates`); components follow the callers
(risk for 0x3d9c4b0, called from 0x3c6d620; node-runtime for 0x3d9ce60, used by 0x5a6e1e0; foundation otherwise).

## Negative results

The codegen-unit split decides whether `current_num_threads` and the CollectResult drop are inlined:
`offline.log` lists the collect_with_consumer lengths for the unit counts it builds. Only 10 and 20 give all three #115 lengths
with this crate name. Earlier scratch builds, which are not part of this log, showed that renaming the
crate or using one 112-byte type for both 112-byte rows also changes which bodies come out at the #115 lengths.

## Unknowns

The real element and closure types; the drop_in_place windows are named after the stand-in types.

## Reproduce

`python3 -B research/work-items/RE-002-node115-alloc-p04-rayon-extend/rebuild.py` replays the stored bodies;
`--build DIR` recompiles. `offline.py DIR` writes `offline.log`.
