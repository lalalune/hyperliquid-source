# RE-009 #11359: compact Slot 2 (`spot_books`) and Slot 1 (`perp_dexs`) order records and multi-height `BTreeSet<u64>`

- Component ID: `abci`, `hl-node` #115 compact state-root inputs under #11359 (synchronization and validation with the real formats).
- Target release and full SHA-256: Linux x86-64 node #115, `artifacts/node/115/hl-node`, 105,896,032 bytes, `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Claim status: observation for the ELF bindings below, re-derived from `artifacts/node/115/hl-node` and executed offline via `tools/x86_115.py` by `verify.py`. The Rust readers are independently authored with `#![forbid(unsafe_code)]`. Real live-captured `#115` state-file parity and progress gates remain unchanged.

## Scope closed

Previously `src/hl-node/src/checkpoint_root/spot_books.rs` (shared by Slot 1 `perp_dexs` and Slot 2 `spot_books`) rejected three valid populated structures with `None`:

1. **272-byte vector records at book `+128` (`0x5aba080` -> `0x59689e0`, descriptor `0x64b6cf0` / `0x64bb2d8`)**:
   - Niche 2-arm enum on `dword[0]`:
     - `dword[0] == 2` (Tag 0): child `[0]` raw qword at `+8` (`0x14199b0`), child `[2]` tag `0`.
     - `dword[0] in 0..=1` (Tag 1): child `[1]` 10-child struct `0x5206e20` (`[0]` `+0x00` `Option<u64>`, `[1]` `+0x10` `Option<u64>`, `[2]` `+0x10c` byte, `[3]` `+0xe0` `(qword, unit)`, `[4]` `+0xe8` `(qword, unit)`, `[5]` `+0xd8` `Option<u32>` `0x4d3f170`, `[6]` `+0xf8` 20B Address, `[7]` `+0x10d` `Option<Enum5>` `0x4d3ee20` -> `0x44e6df0` jump table `0x7d0178`, `[8]` `+0x20` 184B shared `order_core` `0x52071c0`, `[9]` `+0xf0` qword), child `[2]` tag `1`.
2. **224-byte inner account map entries (`0x4da1060` -> `0x59d7fe0`, descriptor `0x64b6ef0` / `0x649ca38`)**:
   - 8-byte key (`+0`) + 216-byte niche 2-arm enum value (`+8`):
     - `dword[0] == 2` (Tag 0): child `[0]` 2-child struct `0x5aad4c0` at `+8` (`[0]` 184B `order_core` `0x52071c0`; `[1]` 3-child group: `+0xc0` byte, `+0xb8` `(qword, unit)` `0x5829540`, `+0xc1` bit enum `0x43d1450`), child `[2]` tag `0`.
     - `dword[0] in 0..=1` (Tag 1): child `[1]` 4-child struct `0x59dcd70` (`[0]` `+0xc8` niche `Option<(qword, unit)>` `0x4d3f290`, `[1]` `+0xd0` `0x4d3f290`, `[2]` `+0x00` 184B `order_core` `0x52071c0`, `[3]` `+0xb8` 2-arm enum `0x5ab10b0`), child `[2]` tag `1`.
3. **Shared 184-byte `order_core` (`0x52071c0`, create `0x5207140`, 9 children, descriptors `0x64a3d10` / `0x64b7008`)**:
   - `[0]` `+0x98` qword, `[1]` `+0x00` `Option<(qword, unit)>` (`0x4d3f4b0`), `[2]` `+0xa0` byte, `[3]` `+0x10` 3-child `0x44e9d30` (`Vec<u64>` `0x3d6a730` + two `Option<u64>` `0x4514af0`), `[4]` `+0x48` 11-arm enum `0x44ea980` (jump table `0x7d01b4`; arm 9 carries qword at `+0x50`), `[5]` `+0xa1` `Option<[u8; 16]>` (`0x4d3ef30`), `[6]` `+0x58` niche `Option<BuilderInfo>` (`0x4d3f6e0`, `1<<63` is `None`, `Some` -> `0x37b9710` with Address, qword, and `Vec<32B>` `0x3d69080` -> `0x37166a0`), `[7]` `+0xb2` bit enum `0x150d5b0`, `[8]` `+0x90` `(qword, unit)` `0x5829540`.
4. **Multi-height `BTreeSet<u64>` (`0x5330270`)**:
   - `u64_set_rows` in `spot_books.rs` (shared by `perp_dexs.rs::set`) walks arbitrary positive heights with parent backlink (`+0x00`), `parent_idx` (`+0x60`), `len` (`+0x62`), edges (`+0x68`), cycle detection, and distinctness checks.

## Offline `#115` execution & verification

```sh
python3 -Bu research/work-items/RE-009-i11359-compact-spot-books-orders/verify.py --check --cargo
(cd research/work-items/RE-009-i11359-compact-spot-books-orders && sha256sum -c MANIFEST.sha256)
```

Pinned `#115` `tools/x86_115.py` BLAKE3 reduction roots (matching `src/hl-node/tests/checkpoint_spot_books_orders.rs` byte-for-byte):
- `0x5aba080` (272B history vector): `f5506f25d72e3d5b65efecc800bba2209066f86c67b4d704ecaf073b487b0134`
- `0x4da1060` (224B inner account map): `99e158bf128c0bea5adecb042fb3bba52604102bbef921adfacbefd78d7515e0`
- `0x5aba6e0` (full Slot 2 with both + height-1 3-node `BTreeSet<u64>`): `1bc01bc22c4dc8155048591ae221368bd689023aead91de643066b4112b492f8`

Output of `verify.py --check` is recorded in [offline.log](offline.log) and pinned in [MANIFEST.sha256](MANIFEST.sha256). No captured binary was executed natively.
