# RE-011: node #115 `JournaledAccount::sload_concrete_error` (`0x4e33680..0x4e33eec`, `+2,156 B`, `100.00%`, `NO-LSDA`)

Static ELF analysis and clean-room `rustc 1.95.0 (59807616e 2026-04-14)` reconstruction of `revm_context_interface::journaled_state::account::JournaledAccount::sload_concrete_error` (monomorphized for the HyperEVM infallible database reference and `JournalEntry`) in Linux x86-64 `artifacts/node/115/hl-node` (SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`). The captured binary is only parsed, never executed.

## Target Identity (`+2,156 B`, `NO-LSDA`)

| Field | Value |
|---|---|
| VA Extent | `0x4e33680..0x4e33eec` (`2,156 B`, file offset `0x4e32680`) |
| Target Body SHA-256 | `c1e90c145832dd4233939ddbb7f86ac7aa06cae8e01860afece6b78a095f6930` |
| FDE / CIE | FDE `#95766` (`va=0xf2b584`, `len=0x50`), CIE `0xca6ed8` (`zR`, `NO-LSDA`) |
| GOT Callers (`#115`) | `0x2977b04`, `0x29942fe`, `0x2994364` (via GOT `0x64e6d90` -> `0x4e33680`) |
| Non-Relocation Match | **`2,132 / 2,132 B` (`100.00%`, `relocation_qualified = True`, `non_relocation_difference_offsets = []`)** |
| Raw Equal Bytes | `2,135 / 2,156 B` (only the 24 relocation displacement bytes differ) |
| Relocations | **`6 / 6` exact** (`3 R_X86_64_GOTPCREL` + `3 R_X86_64_PLT32`) |
| Unwind | Exact `36`-op `DW_CFA_*` program (`0x4c B` FDE, peak `cfa=rsp+288`), `NO-LSDA` |
| Hygiene | `#![forbid(unsafe_code)]` on both workspace crates (`dep`, `sload_4e33680`), `0` external registry crates, `0` `-C llvm-args` |

## Relocations (`6 / 6` Exact)

| Offset | Kind | Target Slot / VA | Resolved Target | Role |
|---|---|---|---|---|
| `+0x02d` | `R_X86_64_GOTPCREL` (`9`) | GOT `0x64dfa78` | `.bss 0x64ffe90` | `foldhash` `SHARED_SEED` |
| `+0x423` | `R_X86_64_PLT32` (`4`) | `0x4e52a90` | `0x4e52a90` | Inner `HashSet<U256>` `hash_one` (occupied cold path) |
| `+0x4ea` | `R_X86_64_PLT32` (`4`) | `0x4e52a90` | `0x4e52a90` | Inner `HashSet<U256>` `hash_one` (vacant path) |
| `+0x635` | `R_X86_64_PLT32` (`4`) | `0x5441fe0` | `0x5441fe0` | `Database::storage(db, address, key) -> U256` |
| `+0x792` | `R_X86_64_GOTPCREL` (`9`) | GOT `0x64e6cf0` | `0x43bc980` | `RawVec<JournalEntry>::grow_one` |
| `+0x819` | `R_X86_64_GOTPCREL` (`9`) | GOT `0x64e7028` | `0x3ee1680` | `RawTable<(U256, EvmStorageSlot)>::reserve_rehash` |

## Observed Behavior & Stand-Ins

1. Looks up `key: U256` in `self.account.storage` (`HashMap<U256, EvmStorageSlot, FoldState>`, SwissTable SSE2 probing with bucket stride `0x68 B`).
2. On `Entry::Occupied`: if `slot.is_cold_transaction_id(self.transaction_id)` (`slot.transaction_id != self.transaction_id || slot.is_cold`), checks EIP-2929 `self.access_list` (`HashMap<Address, HashSet<U256>>`, outer stride `0x40 B`, inner stride `0x20 B`), returns `Err(JournalLoadError::ColdLoadSkipped)` when `is_cold && skip_cold_load`, and warms the slot (resetting `original_value = present_value` when cold).
3. On `Entry::Vacant`: checks `self.access_list` and `skip_cold_load`, loads `U256::ZERO` if `self.account.status & Created != 0` (`[r14+0x8c]`), otherwise tests `self.account.info.account_id` (`[r14+0x78]`) and invokes `Database::storage` (`0x5441fe0`), then inserts `EvmStorageSlot::new(value, self.transaction_id)`.
4. When `is_cold`, appends `JournalEntry::StorageWarmed { address, key }` (`0x58 B`, tag `0x9`) to `self.journal_entries` and returns `Ok(StateLoad::new(slot, is_cold))`.
5. `dep::SHARED_SEED`, `InnerFoldState::hash_one`, `db_storage`, `up_push_journal`, and `up_insert_slot` are pure-safe layout- and ABI-equivalent stand-ins (`0` external crates); only `0x4e33680..0x4e33eec` is claimed.

## Reproduce

```sh
d=research/work-items/RE-011-node115-journaled-account-sload-4e33680
cargo test --offline --locked --manifest-path "$d/harness/Cargo.toml"
python3 "$d/verify.py" --rebuild --controls
python3 "$d/verify.py" --check --controls
python3 -m unittest tests/test_journaled_account_sload_4e33680_115.py
(cd "$d" && sha256sum -c MANIFEST.sha256)
```
