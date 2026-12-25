# RE-011: store one storage slot row in an EVM state table (`0x3d49270`)

Task #3918, component `evm`. Linux x86-64 node #115 only: `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Question: which source reproduces the complete EVM state storage-slot store FDE `0x3d49270..0x3d49a55` (`2,021 B`)?
`RE-009-i3923-abci-lthash-stores` reached an extent mismatch (`2,165 B` vs `2,021 B`), and
`RE-011-node115-evm-table-store` closed the sibling account (`0x3d49a60`, `1,925 B`) and code (`0x3d48af0`, `1,916 B`)
table stores while leaving the slot store `0x3d49270` open. This packet closes `0x3d49270` with 0 non-relocation byte
differences across the full `.eh_frame` FDE.

| FDE | Row | Bytes | Raw equal | Relocations | Other differences |
| --- | --- | ---: | ---: | ---: | ---: |
| `0x3d49270..0x3d49a55` | slot (`SlotKey` -> `SlotVal`) | 2,021 | 1,873 | 40 | 0 |

## Observed in the target (`0x3d49270..0x3d49a55`)

- Identical control flow to the sibling account (`0x3d49a60`) and code (`0x3d48af0`) stores: create `WriteBatch`, look
  up/insert key progress in tracked `BTreeMap<SlotKey, Progress>` (`0x35bfa90` `search_tree`, `0x3704210`
  `or_insert_with`), hold a one-element `Vec` across the key build and `rocksdb_writebatch_put` (failure path calls
  `raw_vec::handle_error` via GOT slot `0x64df498 -> 0x141e264`), optionally record the row (`0x452a5c0`), serialize
  `SlotVal` with `rmp_serde::to_vec` or `to_vec_named` (`0x43c43a0`, modes 23/26/27/28 named, falling back to an empty
  `Vec<u8>` on error), update progress according to the mode byte at `+0x40` (modes 1/3/4 fix; modes 21..=28 destroy
  the batch and return when empty; others count), and write/drop the batch (`0x3d5eba0`).
- Key representation (`SlotKey`, 56 bytes, alignment 8): 32-byte little-endian `U256` limb array at offsets `+0x00..+0x20`
  followed by the 20-byte EVM address at `+0x20..+0x34`.
- Encoded RocksDB key (`0x34` = 52 bytes, concatenated with `db.prefix` and empty suffix via `0x3d9e820`): 20-byte
  address followed by the 4 `u64` slot limbs byte-swapped to big-endian (`slot[3]`, `slot[2]`, `slot[1]`, `slot[0]`).

## What closed the difference (inferred)

- Encoding `SlotKey` into its 52-byte `[u8; 52]` key representation before cloning `db.prefix` keeps the post-clone
  52-byte `_rjem_malloc(0x34)` join block compact enough for LLVM tail-duplication into the empty-prefix branch
  (`0x3d4978a`), matching the target's exact `2,021 B` / `40`-relocation layout.
- Keeping the slot key's big-endian packing to a packed POD layout (`[u8; 20]` + 4 big-endian `u64` limbs) avoids
  extra temporary byte-array allocas before SROA, matching both the exact `bswap` schedule (`0x3d49510..0x3d49519`) and
  the `r15`/`r12` register assignment around `rocksdb_writebatch_put` (`0x3d496f8..0x3d49856`).

## Not determined by the target

- `Key::COUNTED`, the separate `is_none` check before matching progress, and exact source names/module paths, matching
  the documented limits of `RE-011-node115-evm-table-store`.
- `cat`, `drops`, `keep`, and the `main` anchor uses are harness devices that keep shared helpers out of line.

## Build and verification

`rustc +1.95.0`, `opt-level = 3`, `overflow-checks = true`, `lto = "thin"`, `codegen-units = 16`, zero external crates
(`Cargo.lock` has no `registry+` entries).

```bash
python3 -B -O research/work-items/RE-011-i3918-evm-slot-store-3d49270/verify.py --rebuild
python3 -B -O -m unittest tests.test_evm_i3918_slot_store_3d49270_115
```

## Checks and limits

- Complete `.eh_frame` FDE (`0x3d49270..0x3d49a55`, `2,021 B`). Every byte outside the 40 relocation fields is equal
  (`1,861 / 1,861` non-relocation bytes, `1,873` raw-equal bytes).
- All 18 unique relocation operands bind 1-to-1 to distinct Node #115 target addresses or `.rela.dyn` GOT slots.
- 1,044 executed cases (29 modes x 3 tracking states x 4 loaded progress states x 3 value/error states; two stores each
  with distinct 4-limb slot keys verifying big-endian `address || slot.to_be_bytes()` encoding) match an independent
  Python model. This executes only the clean-room reconstruction; no Node #115 code is executed.
- 10 negative controls (flipped byte, truncated body, shifted target, dropped relocation, split operand binding,
  wrong serializer binding, wrong allocation error binding, altered mode mask, swapped progress discriminant, altered
  `0x34` slot-key allocation size) are all rejected.
- Not compared: unwind tables/LSDA and final linked placement.
