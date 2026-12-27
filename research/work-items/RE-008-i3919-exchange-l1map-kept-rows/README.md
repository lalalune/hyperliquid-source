# Rows of a consumed ordered map whose address is in a set, collected into a Vec (0x5b95910)

- Component: exchange. Part of #3919. Its only callers are the two copies of the begin-block pass, 0x54a9c70 (call at 0x54add1e) and 0x54b66b0 (call at 0x54ba5b9).
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, read as data and never run. ELF virtual addresses.
- No gate is requested.

**Result.** The complete function 0x5b95910..0x5b95f44 (1,588 bytes) equals the function that unmodified rustc 1.95.0 emits for `harness/src/lib.rs`: same length, 1,530 bytes equal without masking, every other byte inside one of 17 relocation fields. The unwind program and the exception table are equal.

## Observed

- The argument is the 72-byte iterator of the node's two-form ordered map (tag 2: ring buffer of 32-byte rows; else a B-tree with 20-byte keys and 8-byte values) followed by one captured reference.
- Every row is looked up by its 20-byte key in a B-tree of 20-byte keys without values (`memcmp` search, children at `+0xe8`). Rows found are kept, others are dropped.
- The result is a Vec of 32-byte rows with a first allocation of four. The rest of the iterator is released at the end.
- Both callers build the iterator from an owned map and the reference to a set, and pass the Vec to 0x4dbf230, the construction of an ordered map from rows. So the source is a `filter` of a consumed map collected into such a map.

## Inferred

- The names, and `u64` as value type: any 8-byte type handled as an integer gives the same code (`f64` does not, it gives 1,604 bytes).

## Operands

| Symbol | Node address | Compiled body |
| --- | --- | --- |
| `btree::map::IntoIter<[u8; 20], u64>::dying_next` | 0x51dcbd0 | same function, instantiation, node sizes and length (938 bytes); **the order of its blocks differs** in this harness, so its bytes are not equal |
| `RawVecInner::do_reserve_and_handle` | 0x5963a10 | equal outside its fields |
| drop of the iterator | 0x5b1a9a0 | equal outside its fields (90 bytes) |
| `_rjem_malloc`, `_rjem_sdallocx`, `memcmp`, `handle_error`, `panic_in_cleanup`, `_Unwind_Resume` | see `cases.json` | same symbol by name; bodies not compared here |

The fields are resolved against the node, one address per symbol. `reserve_words`, `reserve_triples`, `drain` and `drop_iter` in the harness are further users of shared helpers, so that those stay functions of their own as in the node; they claim nothing about it.

## Reproduce

```sh
python3 -B research/work-items/RE-008-i3919-exchange-l1map-kept-rows/verify.py --rebuild --check
python3 -B tools/run_tests.py --only tests/test_exchange_l1map_kept_rows_115.py
```

Build: `harness/Cargo.toml`, 16 codegen units, opt-level 3, thin LTO, overflow checks, no further options. `keep_objects.sh` stands for the linker; nothing is linked. [offline.log](offline.log) is the output of the first command.
