# RE-002: which key and value give node #115 the B-tree insert code at 0x1cb18b0 and 0x26dcb60?

- Component ID: `foundation`, dependency `rust-alloc` (issue #11390, Rust `alloc` code)
- Target release and full SHA-256: Linux x86-64 node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source commit / reference commit: rustc 1.95.0 (59807616e 2026-04-14) sysroot `alloc`; bytes 1.11.1 from
  `src/node115-l1-block-number-precompile/vendor/bytes-1.11.1` (the registry cache copy has .crate SHA-256
  `1e748733b7cbc798e1434b6ac524f0c1ff2ab456fe201501e6497c8417a4fc33`)
- Claim status: observation for the six byte comparisons; inference for the stand-in types
- Scope included and excluded: six complete `.eh_frame` FDEs that had no registered window. Their first-party
  callers (0x2cf8f20, 0x3cda570, 0x4d52b60) and the real key and value type names are not covered.

## Result

One probe library, compiled with Rust 1.95.0 (ThinLTO, jemalloc, 16 codegen units; rebuild.py BUILDS), emits two
functions that equal six FDEs of the node. Every byte outside the relocation fields and every exception table is equal,
and every relocation field resolves to one consistent target (records.json, `operands`).

<!-- table -->
| Attribution | Function | Bodies | Windows | Bytes | Bytes outside relocation fields |
| --- | --- | ---: | ---: | ---: | ---: |
| rust-alloc | `BTreeMap::insert_recursing` | 1 | 3 | 16,224 | 15,612 |
| rust-alloc | `BTreeMap::insert_entry` | 1 | 3 | 1,668 | 1,560 |
| Total | | 2 | 6 | 17,892 | 17,172 |
<!-- /table -->

| `insert_recursing` | `VacantEntry::insert_entry` | Caller of `insert_entry` |
| --- | --- | --- |
| 0x1cb18b0 | 0x26dcb60 | 0x2cf8f20 (3,328 B) |
| 0x34b9ef0 | 0x370e350 | 0x3cda570 (2,075 B) |
| 0x4c4b110 | 0x51eea50 | 0x4d52b60 (3,195 B) |

Each `insert_entry` calls the `insert_recursing` in its row by a direct `call` (0x26dcbc2, 0x370e3b2, 0x51eeab2). The
three pairs are the same bodies at three addresses; one probe function is compared against each.

## Evidence (observed in the node)

- 0x26dcb60 allocates a 0x3d8-byte leaf, writes the parent link at +0x210 and the length at +0x3d2, stores the key at
  `0x218 + len*40` and the value at `len*48`: a 40-byte key and a 48-byte value, eleven per leaf.
- The cleanup pads drop the key by `call *0x20(vtable)` with the vtable at key+0, `ptr` at +8, `len` at +0x10 and
  `rdi = &key+0x18`: the drop of `bytes::Bytes`. The value is dropped the same way at value+0x10, only when the word
  at value+0 is 0 (`cmp qword [v], 0; jne`), so the value is an enum with a word-sized tag whose variant 0 holds a
  `Bytes` at +0x10.
- The pads pass the address of the `data` field. bytes 1.11.1 declares `drop: unsafe fn(&mut AtomicPtr<()>, ..)` and
  calls it with `&mut self.data`; bytes 1.12.2 passes the loaded value (`*mut ()`). With 1.12.2 the same rows give
  `insert_entry` 517 B and `insert_recursing` 5,235 B, because the key and value are no longer kept in memory for the
  pads; with 1.11.1 it gives the node's 556 B and 5,408 B. So the node links a `bytes` release with the 1.11 drop
  signature.
- `insert_recursing` compares the split result against 4 six times (offsets 0x22c, 0x249, 0x5fa, 0x8ab, 0x990,
  0xf10): `Option<SplitResult>` uses the first niche of the value tag, so the value enum has four variants. A
  three-variant value gives `cmp $3` at the same six bytes and nothing else differs; `insert_entry` does not use
  the niche and is equal for both.

## Implementation and comparison

src/lib.rs declares `Key = repr(C) (Bytes, u64)` and `Value = enum { A(u64, Bytes), B(u64), C, D }` and calls
`BTreeMap::insert` from two functions whose addresses are taken, so `insert_entry` stays out of line (the method of
RE-002-node115-alloc-p03-entry-layouts, whose scripts this packet reuses with only the crate names changed).
rebuild.py uses the comparison of RE-001-node115-alt-l1map-rows: relocation fields are masked, the exception tables must
be equal, and each field is resolved in the node (GOT slots of `memcpy`/`memmove`, the allocator, panics, the callee).
Callee bodies are not compared. The probe crate is built offline from vendored sources; nothing is executed.

Controls (tests/test_node115_btree_bytes_rows.py): a replay of the stored records, one-bit changes at 16 unmasked
offsets of each of the six windows, a changed exception table, and the three-variant niche (`cmp $3`) are rejected.

Negative results kept from the exploratory builds (not part of this packet): `Value` enums with two variants
(`A(u64, Bytes), B`) give a 4,857-byte `insert_recursing` and a 536-byte `insert_entry`; three variants differ in the
six niche bytes above. These were built in a scratch copy of the probe with more rows; only `Key => Value` is kept.

## Results and limitations

- 6 windows, 17,892 bytes, dependency `rust-alloc`; no first-party credit and no gate change.
- The names `Key` and `Value` and the payloads of variants B to D are stand-ins: the node code shows only the sizes, the
  `Bytes` positions, the tag test and the variant count. The `u64` fields could be any 8-byte type without drop glue.
- Next question: which first-party maps are these? 0x2cf8f20, 0x3cda570 and 0x4d52b60 build the key and value before
  calling `insert_entry`; their string references would name the map.

## Reproduce

```sh
P=research/work-items/RE-002-node115-btree-bytes-rows
python3 -B $P/rebuild.py --build BUILD      # compiles the probe, compares the fresh bodies
python3 -B $P/rebuild.py                    # compares the stored bodies.bin
python3 -B $P/register.py                   # checks the registry shard and evidence pins
python3 -B tools/run_tests.py --only tests/test_node115_btree_bytes_rows.py
```
