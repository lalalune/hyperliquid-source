# RE-004 (`#3908` Batch 14): node #115 token user set and pair search FDEs

- **Component ID**: `assets` (GitHub issue `#3908`, `RE-004`)
- **Target**: Linux x86-64 `hl-node` #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Coordinates**: ELF virtual addresses; bounds are exact `.eh_frame` FDEs (`tools/fde_extents.py`)
- **Build**: `rustc 1.95.0 (59807616e 2026-04-14)`, `--release --offline --locked`, `opt-level = 3`, `overflow-checks = true`, `lto = "thin"`, harness `l1` crate `codegen-units = 256`, harness `one` crate `codegen-units = 1`, `tikv-jemallocator` 0.6.0 as global allocator from `src/node115-risk-spot-keyed-refresh/vendor`, harness crates `#![forbid(unsafe_code)]`
- **Claim status**: observation for the byte comparisons; all names and field meanings are inferences. The `identity` gate stays `false`.

## Bounded question

Can two `assets` FDEs with `spot_meta.rs` panic locations be reproduced from independently authored Rust?

## Result

2 complete first-party FDEs / 1,037 B, 0 non-relocation differences, from 2 distinct compiled bodies.

| FDE | Bytes | Raw-equal | Reloc sites | Attribution | Reconstruction |
| --- | ---: | ---: | ---: | --- | --- |
| `0x3c4ac20..0x3c4ae24` | 516 | 496 | 5 | first-party | `change_users`: add and remove users in a token's user set |
| `0x3c4af90..0x3c4b199` | 521 | 481 | 10 | first-party | `first_two`: first two listed tokens that are unpaired or paired only with a given token |

## Observed semantics

- **`0x3c4ac20`.** Takes the spot metadata, a token number and two vectors of 20-byte values. The token picks a 0x158-byte row at `+0x18`; a missing row panics at `spot_meta.rs:125:37`. Every value of the first vector is inserted into the row's ordered set at `+0x100`, then every value of the second is removed from it.
- **`0x3c4af90`.** Walks the ordered token set at `+0x200` and returns the first two tokens that pass a test, or nothing if fewer than two do. A token passes if it is at least the threshold at `+0x1c8` and its spot list (`+0x58`, length `+0x60`) is empty, or holds one spot whose second word equals the given token. Lists of two or more spots fail.

## Modelling assumptions

- The 20-byte values are taken to be user addresses, and the second word of a 32-byte spot row to be its quote token. Both are inferences.
- `0x3c4af90` calls the ordered-set step `0x37c4aa0`. The harness keeps that step out of line with `#[inline(never)]` in crate `one`, behind a plain wrapper. LLVM hoists the metadata loads above the first call only if the callee looks inlinable before linking, so marking the wrapper itself gives 535 B or more. Why the step stays separate in the original build is not established.

## Limitations

Relocation targets are not placed: calls, GOT slots, strings, constants and `Location` pointers are masked. The panic locations were read separately from the target. Nothing here was executed from the captured binary.

Attempted, not matched, and not claimed:

- `0x449bd50` (470 B): an order builder that takes two 0x128-byte parts by value. The target inlines their drop code on the early return and calls `0x44df210` for it while unwinding. Every layout tried that reproduces `0x44df210` leaves both as calls (294 B); the closest size is 474 B with a different branch form.

## Replay

```sh
p=research/work-items/RE-004-i3908-b14-token-users-and-pairs
PYTHONDONTWRITEBYTECODE=1 python3 "$p/census.py" --verify --rebuild
(cd "$p" && sha256sum -c MANIFEST.sha256)
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v tests.test_assets_i3908_b14_token_users_and_pairs_115
```

The rebuild compiles the vendored jemalloc C source, so it needs `make` and a C compiler.

Negative controls in the test module: a flipped non-relocation byte in each window, a shifted FDE bound and a foreign dependency tag must each fail verification. Output: [offline.log](offline.log).

## Operand content (2026-12-19)

The windows are byte-equal outside relocation fields. The operand-content audit (tools/operand_audit_115.py) compares the constants, strings, statics and panic locations behind each relocation with what node 115 loads. The harness now reports the panic locations node 115 has (l1/src/spot_meta.rs:119:33 and :590:25, in harness l1/src/spot_meta.rs, whose other lines are not recovered). The bodies are unchanged; offline.log holds the audit and the census rebuild.

Follow-up (2026-12-22): tools/panic_locations_115.py reads every Location that #115 loads in the windows; the operand audit had not reached the mutable token lookup at l1/src/spot_meta.rs:125:37 (0x3c4ac20, the same location as the token-freeze window 0x3c4a580). token_mut now sits on that line and column in harness l1/src/spot_meta.rs. Census rebuild unchanged, all first-party locations covered (offline.log).
