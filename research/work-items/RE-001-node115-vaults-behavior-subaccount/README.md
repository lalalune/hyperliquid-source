# RE-001 (#3925): node #115 sub-account behavior vectors for `src/vaults`

- **Target:** Linux x86-64 `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- **Component:** `vaults`. Supports the `behavior` gate for the sub-account routines listed below only; no progress gate is flipped here.
- **Method:** `verify.py` interprets each authenticated `.eh_frame` FDE with `tools/x86_115.py` (the captured binary is never executed), writes differential test vectors to `src/vaults/tests/*.tsv`, verifies byte-patch mutation controls, and reports instruction coverage. Integration tests in `src/vaults/tests/*_115.rs` replay every row against independently authored Rust in `src/vaults/src/sub_account.rs`.

## Sections

| Routine | FDE | Rows | Instructions executed | Mutation controls (all bite) |
| --- | --- | ---: | --- | ---: |
| `SubAccountTracker::is_sub_account` | `0x366b040..0x366b0c6` | 200 | 40/40 (100%) | 13 |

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

## Reproduce

```sh
python3 research/work-items/RE-001-node115-vaults-behavior-subaccount/verify.py
python3 -m unittest -v tests/test_vaults_behavior_subaccount_115.py
cargo +1.95.0 test --offline --locked --manifest-path src/vaults/Cargo.toml --test sub_account_is_sub_account_115
```
