# RE-010-i3919-outcome-deployer-check-420d5f0

Clean-room MIT Rust (`#![forbid(unsafe_code)]`, **zero external crates**) reconstruction and **100.00% bit-for-bit raw-equal** zero-peeking ELF relocation verification of Node `#115` `exchange` (`#3919`) FDE `0x420d5f0..0x420d7e8` (**`504 / 504 B = 100.00%` raw-equal, `0` surviving relocations, `0` diffs**), against Linux x86-64 `hl-node` `#115` (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).

## Matched `#115` FDE

| VA range | Size | Placed relocs | Surviving relocs | Raw equal | Reconstructed symbol / semantics |
|---|---:|---:|---:|---:|---|
| `0x420d5f0..0x420d7e8` | 504 B | 6 | 0 | **504 / 504 B (100.00%)** | `OutcomeTracker::is_outcome_deployer(&Addr, &OutcomeTracker) -> bool` (`tracker.check_outcome_deployer(*user).is_ok()`, callers `0x55da852` & `0x55dab82` in `register_outcome_deployer`) |

## Zero-Peeking Relocation Resolution (`6/6` placed, `0` surviving)

- `memcmp@GOT` -> `.rela.dyn` `R_X86_64_GLOB_DAT` `memcmp` (`0x64dfb50`)
- `VecDeque::binary_search_by` -> registered `node115-foundation-map-search-4554ae0` (`0x4554ae0`)
- `drop_in_place::<L1Error>` (2 sites) -> registered `node115-i3925-error-drop-42320d0` (`0x42320d0`)
- `"not an outcome deployer"` (2 sites) -> unique `.rodata` match (`0x7c8a97`)

## Verification

- Compiler: `rustc 1.95.0 (59807616e 2026-04-14)`, `--edition=2021 -Copt-level=3 -Coverflow-checks=yes -Crelocation-model=pie -Ccodegen-units=16 -Clto=thin`, **zero external crates**.
- Deterministic double-build in isolated temporary directories, `3/3` Rust unit tests (`small_ring_lookup_hits_and_misses`, `large_btree_lookup_hits_and_misses`, `layout_offset_matches_node115`), `2/2` source negative controls (`ctl_wrong_offset_140_to_148`, `ctl_wrong_err_len_23_to_21`), `10/10` single-byte mutation controls rejected.
- Reproduction: `python3 -O -B -m unittest tests/test_exchange_i3919_outcome_deployer_check_420d5f0_115.py`.
