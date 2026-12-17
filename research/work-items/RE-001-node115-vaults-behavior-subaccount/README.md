# RE-001 (#3925): node #115 sub-account behavior vectors for `src/vaults`

- **Target:** Linux x86-64 `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- **Component:** `vaults`. Supports the `behavior` gate for the sub-account routines listed below only; no progress gate is flipped here.
- **Method:** `verify.py` interprets each authenticated `.eh_frame` FDE with `tools/x86_115.py` (the captured binary is never executed), writes differential test vectors to `src/vaults/tests/*.tsv`, verifies byte-patch mutation controls, and reports exact instruction coverage (`not_executed` reported honestly). Integration tests in `src/vaults/tests/*_115.rs` replay every row against independently authored Rust in `src/vaults/src/sub_account.rs`.

## Sections

| Routine | FDE | Rows | Instructions executed | Mutation controls (all bite) |
| --- | --- | ---: | --- | ---: |
| `SubAccountTracker::is_sub_account` | `0x366b040..0x366b0c6` | 200 | 40/40 (100.0%) | 13 |
| `SubAccountTracker::master_lookup` | `0x366af60..0x366b035` | 216 | 65/65 (100.0%) | 16 |
| `SubAccountTracker::new_sub_account_user` | `0x366aca0..0x366af57` | 51 | 138/147 (93.9%; 138/138 non-EH) | 14 |

### `SubAccountTracker::is_sub_account` (`0x366b040..0x366b0c6`, 134 B)

- **Observation (binary-backed):**
  - Reads entry count `len` at `[rdi + 0x58]`.
  - When `len == 0` (`0x366b047`), returns `0` immediately (`0x366b07f`).
  - When `len == 1` (`0x366b049..0x366b07e`), bypasses hashing and loads the single entry pointer from `[rdi + 0x50]`, comparing `[rsi..rsi+0x10]` against `[entries + 0x08..+0x18]` (`movdqu` + `pcmpeqb`) and `[rsi+0x10..+0x14]` against `[entries + 0x18..+0x1c]` (`movd` + `pcmpeqb`), AND-ing the masks (`pand`) and testing `pmovmskb == 0xffff`.
  - When `len >= 2` (`0x366b082..0x366b0c5`), loads `seed0` (`[rdi + 0x80]`) and `seed1` (`[rdi + 0x88]`), calls `0x4717440(seed0, seed1, user_ptr)` to compute the 64-bit hash, calls `0x3ed25b0(rdi + 0x48, hash, user_ptr)`, and returns `rax == 1` (`Option::Some` discriminant).
- **Inferences and hook boundaries:**
  - The symbol name `SubAccountTracker::is_sub_account` and `IndexMap` field layout come from `RE-007-node115-risk-exchange-vaults-logic-byte-matches` and `RE-001-i3925-sub-account-lookup-relocations`.
  - External helpers `0x4717440` (20-byte address hasher) and `0x3ed25b0` (`IndexMapCore::get_index_of`) are modeled by deterministic hooks in `verify.py` that read `entries_ptr` (`[core + 0x08]`), `len` (`[core + 0x10]`), and 48-byte `MapEntry` records `(hash: u64, key: [u8; 20], val: [u8; 20])` from the emulated heap. The helper bodies themselves are not interpreted by this section.
- **Rows (`src/vaults/tests/sub_account_is_sub_account_115.tsv`):** 200 vectors covering `len == 0`, `len == 1` exact hits, hash/master-independence, single-bit flips at all 20 key byte positions (`^ 0x01` and `^ 0x80`), `len in {2, 3, 5, 8, 12}` boundary hits/misses/master-vs-sub confusion, and 96 deterministic LCG cases across lengths `0..10`.
- **Rust:** `vaults::sub_account::SubAccountTracker::is_sub_account` reproduces all 200/200 rows (`src/vaults/tests/sub_account_is_sub_account_115.rs`).
- **Controls:** 13 single-byte patches across length offset, `len == 0` branch, `len == 1` compare, all three SIMD key offsets (`+0x08`, `+0x10`, `+0x18`), `0xffff` mask, `len == 1` `sete`, `core` offset `+0x48`, `seed0`/`seed1` offsets (`+0x80`/`+0x88`), and `len >= 2` `cmp rax, 1` / `sete`. All 13 change rows or halt.

### `SubAccountTracker::master_lookup` (`0x366af60..0x366b035`, 213 B)

- **Observation (binary-backed):**
  - Uses System V sret (`rdi` = 21-byte output `Option<[u8; 20]>`, `rsi` = `&self`, `rdx` = `&user`; returns `rax = rdi`).
  - Reads entry count `len` at `[rsi + 0x58]`:
    - `len == 0` (`0x366af70 -> 0x366afab -> 0x366b010`): writes tag `0` (`None`) at `[sret + 0]`.
    - `len == 1` (`0x366af78..0x366afa9`): compares 20-byte `user` against `entries[0].key` (`+0x08` / `+0x18`) without hashing; on mismatch writes tag `0`, on match jumps to `0x366afed` with `idx = 0`.
    - `len >= 2` (`0x366afaf..0x366b00f`): calls `0x4717440(seed0, seed1, user)` and `0x3ed25b0(self + 0x48, hash, user)`. When `al & 1 == 0`, writes tag `0`; when `al & 1 == 1`, checks `idx < len` (`0x366afe1..0x366afe4`, calling `panic_bounds_check` via GOT `0x64df620` with Location `0x6493b30` on `idx >= len`), then enters `0x366afed`.
  - Shared copy block (`0x366afed..0x366b012`): computes `offset = (idx * 3) << 4` (48-byte stride), copies `[entries + offset + 0x1c..+0x2c]` (`movdqu`) to `[sret + 1..17]` and `[entries + offset + 0x2c..+0x30]` (`mov`) to `[sret + 17..21]`, writes tag `1` (`Some`) at `[sret + 0]`.
- **Inferences and hook boundaries:**
  - Same `SubAccountTracker` / `IndexMapCore` layout and hooks (`0x4717440`, `0x3ed25b0`, GOT `0x64df620` for `panic_bounds_check`).
  - An explicit out-of-bounds index probe (`idx == len` returned by the `0x3ed25b0` hook on the unpatched binary) exercises the 5-instruction `0x366b01f..0x366b035` cold block and verifies `(rdi=2, rsi=2, rdx=0x6493b30)`, achieving 65/65 (100%) instruction coverage.
- **Rows (`src/vaults/tests/sub_account_master_lookup_115.tsv`):** 216 vectors covering `len == 0`, `len == 1` exact hits + hash-independence + all 40 single-bit key flips (`0..20`), `len in {2, 3, 5, 8, 12}` hitting every index `0..len` (verifying the 48-byte entry stride and 20-byte master copy) plus misses/master-vs-sub confusion, and 96 deterministic LCG cases across lengths `0..10`.
- **Rust:** `vaults::sub_account::SubAccountTracker::master_lookup` reproduces all 216/216 rows (`src/vaults/tests/sub_account_master_lookup_115.rs`).
- **Controls:** 16 single-byte patches across length offset, `len == 0` branch, `len == 1` compare, all three SIMD key offsets (`+0x08`, `+0x10`, `+0x18`), `0xffff` mask, `core` offset `+0x48`, `seed0`/`seed1` offsets, `test al, 1; je`, bounds-check `jae -> jb`, 48-byte stride shift `shl 4 -> shl 5`, `val` copy offsets (`+0x1c`, `+0x2c`), and `Option::Some` tag `1 -> 0`. All 16 change rows or stop.

### `SubAccountTracker::new_sub_account_user` (`0x366aca0..0x366af57`, 695 B)

- **Observation (binary-backed):**
  - Uses System V sret (`rdi` = `Result<User, L1Err>`, `rsi` = `&self`, `rdx` = `&master`, `rcx` = `&NaiveDateTime`).
  - Queries `0x4716880(self, master)`: when null (`0x366af10`), sets existing sub-account count `n = 0`; when non-null (`0x366accb`), loads `n = [rax + 0x10]`.
  - Allocates 16 bytes via `_rjem_malloc` (GOT `0x64df480`, calling `handle_alloc_error(1, 16)` via GOT `0x64df498` on null) and copies `.rodata` `"createSubAccount"` (`0x450960`, 16 bytes).
  - Decodes chrono `NaiveDateTime` (`[r15 + 0]` packed `(year << 13) | (ordinal << 4) | flags`, `[r15 + 4]` `secs`, `[r15 + 8]` `nanos`) into Unix milliseconds (`0x366aced..0x366ad9f`), handling both `year <= 0` (`0x366ad0b..0x366ad32`) and `year > 0`, truncating `nanos / 1_000_000`, and clamping negative pre-1970 millisecond values to `0` (`cmovg`).
  - Calls `0x44e8140` (`ethabi::encode` `0x169e350`) on `("createSubAccount", master, n, time_ms)`, hashes the ABI-encoded bytes with `Keccak::v256` (rate `0x88`, `Keccak::update` `0x5cda910`, `Keccak::finalize` `0x5cdad40`, `keccak_f1600` `0x5cda380`), frees the ABI buffer via `_rjem_sdallocx`, copies the first 20 digest bytes to `[sret + 2..22]`, and writes `TAG_SUCCESS = 0x1a2` at `[sret + 0..2]`.
- **Inferences, zero-stub ABI/Keccak execution, and coverage boundary:**
  - `DeriveAddressRig` executes **real node #115 `0x44e8140`, `0x169e350` (`ethabi::encode`), `0x5cda910` (`Keccak::update`), `0x5cdad40` (`Keccak::finalize`), and `0x5cda380` (`keccak_f1600`) natively** with zero ABI or crypto stubs — only `0x4716880` (`master_to_sub_accounts.get`) and libc/jemalloc memory hooks are stubbed.
  - An explicit OOM probe (`_rjem_malloc` returning `0` on the unpatched binary) exercises `0x366af27..0x366af36` and verifies `handle_alloc_error(1, 16)`.
  - Coverage is **138/147 (93.9%)** total instructions: the 9 unexecuted instructions (`0x366af37..0x366af52`) are the DWARF EH unwinding landing pad (`mov rbx, rax; ...; call _Unwind_Resume`), unreachable without an unwinding panic inside `Keccak`/`memcpy`. All **138/138 (100.0%)** non-EH instructions are executed.
- **Rows (`src/vaults/tests/sub_account_derive_address_115.tsv`):** 51 vectors covering absent vs present `n = 0`, counts up to `i64::MAX`, exact Unix epoch (`1970-01-01`), sub-ms nanosecond truncation, pre-epoch clamping (`1969-12-31 23:59:59.999` -> `0`), BCE (`year <= 0`: `0`, `-1`, `-400`), Gregorian leap/century rules (`1900`, `2000`, `2024`, `2100`, `2400`, `9999`), boundary masters, and 16 deterministic LCG cases.
- **Rust:** `vaults::sub_account::derive_sub_account_address` (backed by `vaults::address::keccak256`) reproduces all 51/51 rows bit-for-bit (`src/vaults/tests/sub_account_derive_address_115.rs`).
- **Controls:** 14 single-byte patches across master-lookup branch, count offset `+0x10`, `NaiveDate` year/ordinal shifts, `year > 0` branch, leap factor `1461`, epoch offset `-719163`, seconds/day `86400`, ms/sec `1000`, pre-epoch `cmovg`, tag length `16 -> 15`, Keccak rate `0x88 -> 0x89`, output copy offset `+2`, and `TAG_SUCCESS 0x1a2 -> 0x2a2`. All 14 change rows or stop.

## Reproduce

```sh
python3 research/work-items/RE-001-node115-vaults-behavior-subaccount/verify.py
python3 -m unittest -v tests/test_vaults_behavior_subaccount_115.py
cargo +1.95.0 test --offline --locked --manifest-path src/vaults/Cargo.toml --test sub_account_is_sub_account_115 --test sub_account_master_lookup_115 --test sub_account_derive_address_115
```
