# RE-011-node115-bridge-identity-batch-25

## Target

- Artifact: `artifacts/node/115/hl-node`
- SHA-256: `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Component: `bridge` (GitHub Issue #3917)
- Compiler: `rustc 1.95.0 (59807616e 2026-04-14)` with default release flags (`opt-level = 3`, `overflow-checks = true`, `codegen-units = 16`, `lto = "thin"`, zero custom LLVM flags, zero `crates.io` dependencies).

## Scope

Reconstructs `VacantEntry::insert_entry`, `VacantEntry::insert`, `OccupiedEntry::into_mut`, `OccupiedEntry::insert`, and `SmallMap::insert` in `src/bridge/src/small_map.rs` (with unit tests in `src/bridge/tests/small_map.rs`) and proves relocation-qualified byte identity for **11 previously unregistered `#115` `.eh_frame` FDEs (`4,859 B`, `4,687/4,687` non-relocation bytes equal = `100.00%`, `43/43` verified relocations, `43/43` omission controls and `330/330` single-byte flip controls rejected)**:

| Start VA | End VA | Size | Non-reloc | Relocs | Description |
|---|---:|---:|---:|---:|---|
| `0x4353110` | `0x4353286` | 374 B | 370/370 | 1 | saturating stake sum over `SmallMap<[u8; 32], u64>` iterator |
| `0x35beca0` | `0x35bee18` | 376 B | 372/372 | 1 | `btree::search::NodeRef::search_tree` (`EthKey`, `UniqueKeyState<UserUsd>`) |
| `0x45544d0` | `0x4554607` | 311 B | 299/299 | 3 | `VecDeque<(EthKey, UniqueKeyState<UserUsd>)>::binary_search_by` |
| `0x35be700` | `0x35be878` | 376 B | 372/372 | 1 | `btree::search::NodeRef::search_tree` (`EthKey`, `FinishedDeposit`) |
| `0x4556720` | `0x4556849` | 297 B | 285/285 | 3 | `VecDeque<(EthKey, FinishedDeposit)>::binary_search_by` |
| `0x45450e0` | `0x454527e` | 414 B | 406/406 | 2 | `slice::binary_search_by` (`(EthKey, FinishedDeposit)`) |
| `0x3ccbbb0` | `0x3ccc04d` | 1,181 B | 1,145/1,145 | 9 | `bridge::small_map::SmallMap<EthKey, FinishedDeposit>::entry` |
| `0x451f3b0` | `0x451f559` | 425 B | 389/389 | 9 | `BTreeSet<[u8; 20]>::from_iter` over `SmallMap<[u8; 20], ()>` keys |
| `0x4557490` | `0x45577bc` | 812 B | 792/792 | 5 | `VecDeque<(WithdrawalKey, BridgeTime)>::binary_search_by` |
| `0x46ef6d0` | `0x46ef70a` | 58 B | 46/46 | 3 | `<T as fmt::Display>::fmt` forwarding to `Debug` |
| `0x54c9b80` | `0x54c9c6b` | 235 B | 211/211 | 6 | freeze height range check (`LazyLock` + `saturating_add(50_000)`) |

## Verification

- `Cargo.lock` contains `0` `registry+` (`crates.io`) entries; both `src/bridge` tests and `verify.py` execute cleanly offline under an empty `CARGO_HOME`.
- Every `CALL` target is verified to land on an `#115` `.eh_frame` FDE start (or `_Unwind_Resume`), every `GOT` slot matches `.rela.dyn`/`.dynsym`, every `PC32` target matches its `.rodata` constant, `.data.rel.ro` `Location` or `FnMut` vtable, `.text` fn pointer, or `.data`/`.bss` `LazyLock` base+offset (`+0x18`).
- Run `python3 research/work-items/RE-011-node115-bridge-identity-batch-25/verify.py` and `python3 -m unittest tests/test_bridge_identity_batch_25_115.py`.
