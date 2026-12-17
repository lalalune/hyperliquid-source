# RE-009 (#3910): ArchiveIndex `Table::read::<EvmTxLookup>` at 0x2698760 matches outside relocation fields

Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Toolchain: rustc 1.95.0 (59807616e 2026-04-14), release, ThinLTO, `overflow-checks = true`.

One newly registered window: `node115-fp-storage-index-read-2698760`, the complete
`.eh_frame` FDE 0x2698760..0x2698b16 (**950 B**), in `research/byte-windows/fp-storage.json`.
The extent was not registered before this packet (`overlaps.py` prints nothing).

## Observation (all numbers from `offline.log`)

- `build.sh` builds this probe crate (`probe.rs` calls `ArchiveIndex::transaction`,
  `ArchiveIndex::block_number` and `BlockReader::block`) against
  `src/node115-db/archive-block` with empty native archives. The rebuilt
  `node115_archive_block::index::table::Table::read` for `EvmTxLookup` is 950 B; the
  target FDE is 950 B.
- `match.py --object`: a fresh build gives the same object bytes as `read-rebuilt.bin`
  (sha256 `bc1c6c7d…0dfc`) and the same 35 relocations.
- Raw equal 815 of 950 B; every differing byte lies in the 140 masked relocation bytes, and
  every byte outside relocation fields is equal (`unmasked equal True`).
- 34 of 35 relocations are bound by checking the target operand: direct calls land on the
  registered windows named in `match.py` (`concat` 0x231fef0 twice, `get_pinned` 0x2a0d810,
  `encoded_input` 0x26e2a80, the `io::Error`, MessagePack error and `[Vec<u8>; 2]` drops), the
  `String` Display reference reaches 0x262da70, GOT loads use slots whose `.rela.dyn` entry is
  GLOB_DAT of the same symbol or RELATIVE to the registered window of that symbol, the four
  `_Unwind_Resume` calls reach the `.plt` stub of its JUMP_SLOT, and the format template
  reference reads the same 6 bytes (`c0023a20c000`) as the rebuilt `.rodata`.
- Unbound: the direct call at +0x1aa (`rmp_serde` `Deserializer::any_inner` for the
  `EvmTxLookup` visitor) goes to 0x1a17fb0, which has no registered window.
- Controls (`controls.py`): without the `table` module (Table and read back in `index`), read
  is 946 B with 120 raw-equal bytes and no `mov rax,rbx` epilogue (internalized calling
  convention); with `Err(_)` instead of `Err(_e)` for the storage error, 802 raw-equal bytes.
- The crate tests pass with the new source (`cargo test --features archive-index`, 21 tests,
  last section of `offline.log`).

## Source shape (`src/node115-db/archive-block/index.rs`)

- `Table` sits in its own `table` module; `transaction` and `block_number` call it from
  `index`. The separate codegen unit keeps `read` on the C ABI and `get_pinned` on `&DB`
  (Arc payload, +0x10).
- The key is `[{ prefix = [prefix.clone(), hash.to_vec()].concat() }, Vec::new()].concat()`,
  passed straight to `get_pinned`; `prefix` ends inside the first array element, so both concat
  outputs share one stack slot as in the target.
- `Err(_e) => return None` for the storage error. `lookup` decodes with the deserializer scoped
  to a block, so the format arguments reuse its slot; the decoder error is dropped, then the
  pin, then the formatted diagnostic.

## Inference

- `block_number` at 0x2698b20 is the same generic body for `u64`. This source does **not**
  match it (the diagnostic and return paths still differ), and it is not registered here.
- 0x1a17fb0 is presumably the `any_inner` instantiation for the `EvmTxLookup` visitor; this
  packet neither binds nor credits it.

## Unknowns

- Why the `u64` instantiation keeps a Result niche re-check in the model and not in the target.
- Owner of the unregistered callee 0x1a17fb0.

Static analysis and builds of committed source only; no execution of #115 code. MIT.
