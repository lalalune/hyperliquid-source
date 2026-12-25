# Merge of one precompile outcome map into another

- Component: foundation; dependencies: none. Issue: #3906.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** The complete function `0x4d52b60..0x4d537db` (3,195 bytes) equals a function that rustc 1.95.0 emits for the harness in this
packet: equal length, 3,071 bytes equal without masking, 35 relocation fields, and no difference outside those fields. The unwind program and
the 156-byte exception table are equal too. The stored body keeps the compiler's own fields; no target byte is written into it.

Observed:

- The first argument is a two-state map: a ring of 88-byte rows or a B-tree. The second is another such map, consumed row by row in key order.
- Each row goes through the insertion of `base/src/l1_map`: a tree below 32 rows becomes a ring again, a ring with 64 rows becomes a tree when
  the key is new, and an existing key has its value replaced and the previous one dropped.
- The panic locations are `base/src/l1_map/entry.rs:64:17` with the message "Out of bounds access". One is on the path that replaces a value,
  the other on the path that inserts a row, so the index is checked once more after an insertion.
- The key is a `Bytes` compared by content, then a `u64`. The value has four states; one of them holds a second `Bytes`.

Inferred: all names, and that the function is a method that takes the other map as `Self`. A generic `extend` over `IntoIterator` with the same
loop gives the same length and differs in 159 bytes of the prologue, in the registers of the storage test. The method form removes these.

Harness: crate `b` (package `base`) holds the map, `main` only keeps one instance alive. `entry` and the demotion policy come from
[node115-base](../../../src/node115-base/src/l1_map.rs). `jem` is an allocator with the call shape of tikv-jemallocator. 9 codegen units; the
count decides which helpers are inlined and says nothing about the build of the node.

The operands of the node are only read to resolve the fields: [records.json](records.json) lists every field with its address. Of the 14
referents, 9 are compiled here and equal in content. Two are bound by their place alone, not by an equal body: the insertion into the ring
`0x57ee210` (311 bytes here, 312 in the node) and the collection into a tree `0x51559a0` (same length, 125 bytes differ). The remaining three
are the unwinder, the allocator and `memcmp`.

Open: `0x2cf8f20` (3,328 bytes) has the same loop over the same row size. No tested unit count of this harness reaches it.

## Reproduce

From the repository root with rustc 1.95.0 and its Linux x86-64 target:

```sh
python3 -B research/work-items/RE-001-node115-l1map-absorb/verify.py --rebuild --controls
python3 -B tools/run_tests.py --only tests/test_l1map_absorb_115.py
```

`verify.py` without options replays the stored body. [offline.log](offline.log) is the output of the first command.
