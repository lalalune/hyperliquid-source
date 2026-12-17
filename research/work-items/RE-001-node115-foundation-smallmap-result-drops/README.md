# RE-001 #3906 · Drops of Result<SmallMap<K, V>, serde_json::Error> outside the RE-002 call graph

Linux x86-64 hl-node #115 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static only: the captured binary is read, never executed.

## Question

[RE-002-node115-elf-json-small-map](../RE-002-node115-elf-json-small-map/) registers the drop glue of
`Result<SmallMap<K, V>, serde_json::Error>` only where a matched JSON reader reaches it. Do more complete FDEs carry the
same drop, and does every callee of each one agree with the model?

## Result: 24 new windows, 4,108 bytes (3,566 raw-equal), partial

* 24 complete .text FDEs (11 of 169 B, 13 of 173 B) are registered as
  [foundation-smallmap-result-drops](../../byte-windows/foundation-smallmap-result-drops.json), component
  `foundation`, dependency `rust-core` (compiler drop glue over the foundation map type). 22 use the
  io::Error-by-reference build, 2 the by-value build. The 576 non-raw-equal bytes are relocation fields only.
* 30 FDEs that already have windows pass the same checks and are kept as controls only (no credit).
* 6 FDEs are relocation-qualified but rejected by the destination check (`rejected` in [windows.json](windows.json)):
  0x4deb4d0 and 0x4dec1e0 call a second io::Error drop copy (0x4df4820), not the one of the canonical; 0x2de6980
  calls a BTreeMap drop whose layout is not in the model grid; 0x3cf77c0, 0x3cffee0 and 0x3f27850 are already
  registered (as `node115-foundation-l1map-drop-w2-*`) and are not changed here.

## Method

* [build.py](build.py) `--generate` writes [harness/src/main.rs](harness/src/main.rs): `drop_in_place::<Result<SmallMap<K,
  V>, serde_json::Error>>` and a second user of `BTreeMap<K, V>`'s drop for 376 plain (K, V) layouts whose pair
  size is one of 15 strides. `SmallMap` is the RE-002 model crate itself (path dependency); serde_json 1.0.154 is the
  vendored copy; the io::Error drop arrangement (`keep_one`/`keep_two` or by reference) is the one of RE-002.
* `--build` compiles it with rustc 1.95.0 twice (value and `drop_by_reference`), release, opt-level 3,
  overflow-checks, ThinLTO, codegen-units 16, v0 mangling, objects only (`-Clinker=true`), and stores the drop bodies
  and their out-of-line callees in [bodies.bin](bodies.bin) / [bodies.json](bodies.json).
* `--match` compares every .text FDE of a compiled length. A window needs, for one model (K, V):
  1. the drop body relocation-qualified equal to the FDE;
  2. fixed destinations equal to those of the registered canonical of the same build
     (`node115-fp-elf-json-small-map-2de44b0` by reference, `-3cf6a70` by value): the sdallocx GOT slot, the
     `_Unwind_Resume` PLT entry and the shared io::Error drop;
  3. the per-type `<BTreeMap<K, V> as Drop>::drop` destination is the start of a complete FDE with the same length and
     the same multiset of instructions (immediates and displacements kept; rip-relative operands and branch targets
     masked) as the compiled callee of that same model.

## Limits (observed, not hidden)

* No callee is relocation-qualified equal to the compiled BTreeMap drop: in all 54 checked callees the compiled
  body differs from the target only by instruction order (e.g. `mov eax, 0` / `mov rdi, rbx` swapped), which is why
  criterion 3 is a multiset comparison. It keeps every node-layout constant. On the canonical callee 0x2474870 it
  accepts 8 of 174 compiled 845-byte BTreeMap drops per build, all with 32-byte key + value entries such as
  `(u64, [u64; 3])` (the BTreeMap drop of plain K, V depends only on the node layout; the test asserts that fewer than a
  quarter of same-length callees pass).
* Key and value types are layout-equivalent representatives; the real types are not identified.
* VecDeque-element drops (190-198 B bodies with element drop glue) are not modelled here.

## Reproduce

```
python3 research/work-items/RE-001-node115-foundation-smallmap-result-drops/build.py --generate --build --match
python3 -m unittest tests/test_foundation_smallmap_result_drops_115.py
```

[offline.log](offline.log) holds the commands and outputs behind every number above.
