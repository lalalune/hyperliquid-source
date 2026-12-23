## RE-017 (lane #3908): node #115 non-empty row filter 0x294cc60, rebuilt from source

- **Component ID**: `assets` (GitHub issue `#3908`). Owner table: lead `assets` (rule callers-first-party; its only caller 0x236b500 is first-party).
- **Target**: Linux x86-64 `hl-node` #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Coordinates**: ELF virtual addresses; the bound is the exact `.eh_frame` FDE (`tools/fde_extents.py`)
- **Build**: `rustc 1.95.0 (59807616e 2026-04-14)`, `cargo build --release --target x86_64-unknown-linux-gnu --offline --locked --manifest-path harness/Cargo.toml`, opt-level 3, overflow-checks, thin LTO, `l1` crate codegen-units 16, `tikv-jemallocator` 0.6.0 global allocator from `src/node115-risk-spot-keyed-refresh/vendor`, `RUSTFLAGS=-C save-temps ` only to keep the post-LTO objects, CARGO_INCREMENTAL=0.
- **Claim status**: the byte comparison is an observation; the names, the types of the fields the predicate does not read, and the field order are inferences. No gate is flipped.

## Result

One complete FDE, `0x294cc60..0x294cea8`, 584 B. The compiled body has the same length, 576 B are raw-equal, and the only 8 differing bytes are the two relocation fields (the call to the B-tree step 0x244a820 and the GOT call to the deallocator). 0 bytes differ outside relocations; the normalized disassembly is equal, 141 instructions on each side (`offline.log`). Relocation targets are masked, not placed.

| FDE | Bytes | Raw-equal | Reloc sites | Attribution | Reconstruction |
| --- | ---: | ---: | ---: | --- | --- |
| `0x294cc60..0x294cea8` | 584 | 576 | 2 | first-party (assets) | `Iterator::find` used by `Filter::next` over the owned values of an `L1Map<u64, Row>` |

## Observed semantics (from the target)

- Arguments: the 128-byte `Option<Row>` output, the iterator, and a pointer to the predicate at iterator +0x48, which the body never reads (a zero-sized closure). The only caller 0x236b500 calls it at 0x236b523 and 0x236b7f2, the first-element and loop calls of `Vec` collection, and stores 128-byte elements.
- The iterator is the hybrid map's owning iterator. Tag 2 in its first word selects the ring (capacity +8, buffer +0x10, head +0x18, length +0x20, 136-byte entries, value at entry +8); otherwise the B-tree step 0x244a820 returns a leaf and an index and the value is read at leaf + index * 0x80. The key is never read.
- A value whose first word is 2 is `None` (end). A value is returned when the f64 at +0x68 or +0x70 is non-zero, or the word at +0x10 or +0x30 is non-zero, or bit 0 of the word at +0x40 is set, tested in that order. Otherwise it is dropped, which frees only the byte buffer with capacity at +0x50 and pointer at +0x58 (size = capacity, alignment 1), and the loop continues.

## Modelling assumptions

- `Row` is a `repr(C)` layout stand-in that puts each observed field at its observed offset: an `Option<u64>` at +0 (its tag carries the outer `None` = 2), the two tested words, an `Option<u64>` at +0x40, a `String` at +0x50 and two f64 at +0x68. The untested words (+0x18..+0x30, +0x38, +0x78) are plain u64 placeholders. `repr(C)` is a device: the node's declaration order and real field types are not known.
- The predicate is written as `!row.is_empty()`, with `is_empty` the conjunction of the five tests in the target's order.
- `harness/l1/src/l1_map.rs` is the hybrid map of `RE-001-node115-alt-l1map-insert` (its `src/l1_map.rs`) with an owning `IntoIter` (ring `IntoIter` or `BTreeMap` `IntoIter`) appended; that iterator is inferred from this function's two paths.

## Limitations

- Only one build setting was tried for the committed harness (codegen-units 16 for `l1`); an earlier single-crate probe at codegen-units 16 gave the same 584 B instance. Other unit counts are untested.
- The caller 0x236b500 and the B-tree step 0x244a820 are not reconstructed or claimed here.
- Nothing from the captured binary was executed.

## Replay

```sh
p=research/work-items/RE-017-node115-nonempty-row-values
PYTHONDONTWRITEBYTECODE=1 python3 $p/census.py --verify --rebuild
(cd $p && sha256sum -c MANIFEST.sha256)
PYTHONDONTWRITEBYTECODE=1 python3 tools/run_tests.py --only tests/test_assets_nonempty_row_values_115.py
```
