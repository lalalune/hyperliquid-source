# RE-001 (#3925): node #115 sub-account behavior vectors for `src/vaults`

- **Target:** Linux x86-64 `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- **Component:** `vaults`. Supports the `behavior` gate for the sub-account routines listed below only; no progress gate is flipped here.
- **Method:** `verify.py` interprets each authenticated `.eh_frame` FDE with `tools/x86_115.py` (the captured binary is never executed), writes differential test vectors to `src/vaults/tests/*.tsv`, verifies byte-patch mutation controls, and reports instruction coverage. Integration tests in `src/vaults/tests/*_115.rs` replay every row against independently authored Rust in `src/vaults/src/sub_account.rs`.

## Sections

| Routine | FDE | Rows | Instructions executed | Mutation controls (all bite) |
| --- | --- | ---: | --- | ---: |
| `SubAccountTracker::is_sub_account` | `0x366b040..0x366b0c6` | 200 | 40/40 (100%) | 13 |
| `SubAccountTracker::master_lookup` | `0x366af60..0x366b035` | 216 | 65/65 (100%) | 16 |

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

## Reproduce

```sh
python3 research/work-items/RE-001-node115-vaults-behavior-subaccount/verify.py
python3 -m unittest -v tests/test_vaults_behavior_subaccount_115.py
cargo +1.95.0 test --offline --locked --manifest-path src/vaults/Cargo.toml --test sub_account_is_sub_account_115 --test sub_account_master_lookup_115
```
