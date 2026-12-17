# RE-011 · node EVM block to Reth115 wire block, 0x176b890 (#3918)

Linux x86-64 hl-node #115 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
One function, 463 bytes (complete `.eh_frame` FDE 0x176b890..0x176ba5f). Relocation-qualified match:
the post-ThinLTO object body of the harness function equals the target in every byte outside the
9 relocation fields (433 raw-equal bytes, 36 masked, 0 unmasked unequal), and each relocation symbol
decodes to exactly one distinct target destination.

## Observations (offline.log, object.json)

- Reached only through GOT slot 0x64e22d0 (one `R_X86_64_RELATIVE`, addend 0x176b890); no direct calls.
  The Reth115 JSON serializer 0x22eb100 (RE-011-node115-evm-reth115-json-22eb100) calls that slot.
- Input layout: header 0x300 bytes, hash cell at +0x300 (`once_cell` sync cell: state word compared with 2
  = COMPLETE, `Option<[u8; 32]>` tag at +0x308, value at +0x309), transactions `Vec` at +0x330
  (element 0x150 bytes), ommers `Vec` at +0x348, withdrawals `Option<Vec<_>>` at +0x360 (element 0x30).
- Output layout: header 0x300 + hash 0x20, then transactions, ommers, withdrawals at +0x320/+0x338/+0x350.
- Destinations: `once_cell` `OnceCell::initialize` 0x176eca0 (hash filled on demand, already registered as a
  vendored-crate window), in-place `from_iter` 0x1768fe0 (0x150 -> 0x130 byte elements, 16-byte aligned),
  `drop_in_place<EvmBlock>` 0x176bf90 (80 bytes, whole-block drop on the hash path),
  `drop_in_place<Vec<Header>>` 0x176c350 (registered), `_Unwind_Resume` 0x63f0a50, GOT slots for
  memcpy, `_rjem_sdallocx` (jemalloc sized free) and `panic_in_cleanup`.
- Unwind order after the transaction conversion: header copy, withdrawals, ommers.
- Negative controls (same harness, one change each, `verify.py --control` / `--cgu`):
  without `let b = b;` 519 B / 49 shape lines; `EvmBlock` without `repr(C)` 442 B / 29;
  `SealedBlockWire` without `repr(C)` 445 B / 14; system allocator 448 B / 7; `--cgu 1` 1000 B / 261.
  Not discriminating: edition 2021 (463 B / 0) and `--cgu 2` (463 B / 0).

## Inferences

- Source shape: the hash is taken with `get_or_init` on the intact block, the block is then moved as a whole
  and destructured (`let b = b;` gives the whole-block drop at 0x176bf90 on the hash path and the
  header/withdrawals/ommers unwind order), and the transactions are converted with
  `into_iter().map(Into::into).collect()`.
- The node crate is the one modelled as `alt_evm_decode` in RE-011-alt-evm-decoders (same `Header`
  drop glue 0x176c350); attribution evm, first party.
- `EvmBlock` and `SealedBlockWire` are pinned with `repr(C)`; the real crate reaches the same order
  through its own field types. Header, transaction and withdrawal types are layout stand-ins (`harness/rethp`);
  only their sizes and alignment are proven. Names other than `Reth115`, `header`, `body` are ours.
- Only 0x176b890 is claimed. Callees are not claimed here.

## Reproduce (offline, cargo +1.95.0, crates from the local registry cache)

```
python3 -B research/work-items/RE-011-node115-evm-block-wire-176b890/verify.py --rebuild
python3 -B research/work-items/RE-011-node115-evm-block-wire-176b890/qualify.py --rebuild
python3 -B research/work-items/RE-011-node115-evm-block-wire-176b890/verify.py --control no-let-move
python3 -B -m unittest tests.test_evm_block_wire_176b890_115
```

No captured program is executed. No gate changes.
