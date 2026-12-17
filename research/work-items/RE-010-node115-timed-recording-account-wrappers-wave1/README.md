# RE-010 #3924: Timed & Recording Action-Dispatch Entry Wrappers Wave 1 (`+102,748 B`, 52 FDEs)

- **Target binary:** `artifacts/node/115/hl-node`
- **Target SHA-256:** `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Component:** `action-dispatch` (Issue #3924)
- **Compiler:** `rustc 1.95.0` (LLVM 22.1.2, edition 2021, `-C opt-level=3 -C overflow-checks=yes -C codegen-units=16 -C lto=thin`)
- **Claim status:** Observation for all FDE extents, compiled object bytes, non-relocation byte comparisons, and relocation target bindings (including every per-action handler VA from `RE-010-node115-action-entry-inventory/entries.tsv`). Supports `.text` reconstruction toward `action-dispatch` `identity`.

## Structural Discovery

Comparing the 92 `timed` and 92 `recording` action-dispatch entry wrappers (`380,552 B` total) against their `central` counterparts shows why they are ~811 B larger:
1. In `central`, the two-hop override resolver (`0x2a8ab70`, 741 B) is called out-of-line; in `timed` and `recording`, `rustc 1.95.0` ThinLTO inlines `resolve` across CGUs (modeled by placing `override_lookup/native.rs`'s `resolve` in a separate module `res_mod.rs` with `#[inline]` while keeping `Map::get` unannotated).
2. All 92 `recording` wrappers share exact length and instruction sequences with `timed`, differing only by the `+0xb70` state layout shift (`map` at `0x1588`, `prior_keys` at `0x16e8`, `alias_table` at `0x4810`) and copy-specific relocation targets (`check2 = 0x5551920` vs `0x5551540`, plus recording handler VAs).

## Matched FDEs (`52 FDEs`, `102,748 B`, `100.0%` Non-Relocation Match)

| Template | Build Profile | Action Indices | FDEs (`timed` + `recording`) | Size Each | Subtotal | Non-Reloc Match |
| --- | --- | --- | ---: | ---: | ---: | --- |
| `value` (prior-key clones) | standard ThinLTO | `1, 6, 8, 21, 25, 27, 45, 55, 80, 84` | 20 | 1,898 B | 37,960 B | 1,834 / 1,834 |
| `dexvalue` | `-tail-dup-placement-threshold=0` | `7, 13, 42, 44, 48, 51` | 12 | 2,062 B | 24,744 B | 1,986 / 1,986 |
| `outcomevalue` | `-tail-dup-placement-threshold=0` | `79, 88` | 4 | 2,062 B | 8,248 B | 1,986 / 1,986 |
| `ack` | standard ThinLTO | `47, 74` | 4 | 2,010 B | 8,040 B | 1,946 / 1,946 |
| `enable` | standard ThinLTO | `72` | 2 | 2,018 B | 4,036 B | 1,954 / 1,954 |
| `agent` | standard ThinLTO | `78` | 2 | 2,018 B | 4,036 B | 1,954 / 1,954 |
| `validator` | standard ThinLTO | `17` | 2 | 1,992 B | 3,984 B | 1,928 / 1,928 |
| `claim` | standard ThinLTO | `5` | 2 | 1,986 B | 3,972 B | 1,922 / 1,922 |
| `withdraw` | standard ThinLTO | `61` | 2 | 1,937 B | 3,874 B | 1,873 / 1,873 |
| `reassess` | standard ThinLTO | `64` | 2 | 1,927 B | 3,854 B | 1,859 / 1,859 |
| **Total** | | **26 actions x 2 copies** | **52** | | **102,748 B** | **100.0%** |

## Rule-H & Operand Verification

- `timed` (`shift = 0x0`) and `recording` (`shift = 0xb70`) are compiled separately; each window binds its own distinct handler VA, `check2` VA (`0x5551540` vs `0x5551920`), and all shared helper/GOT/Location operands.
- No window shares a handler VA with another action (except `enable`/`agent`, which both call the shared abstraction handler `0x560eb10`/`0x560dd90`).

## Reproduce & Verify

The shared `ad_val_ref` harness needs the nine crates.io packages pinned in
its lockfile. On a machine with an empty Cargo cache, prepare these once
before the offline checks with
`cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-010-node115-action-dispatch-logic-byte-matches/harness/Cargo.toml`.

```sh
python3 research/work-items/RE-010-node115-timed-recording-account-wrappers-wave1/verify.py
(cd research/work-items/RE-010-node115-timed-recording-account-wrappers-wave1 && sha256sum -c MANIFEST.sha256)
python3 -m unittest tests.test_action_dispatch_timed_recording_account_wrappers_wave1_115 -v
```
