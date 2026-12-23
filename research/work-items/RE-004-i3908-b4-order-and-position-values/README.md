# RE-004 (`#3908` Batch 4): node #115 trigger price, reducible size, outcome and running-total FDEs

- **Component ID**: `assets` (GitHub issue `#3908`, `RE-004`)
- **Target**: Linux x86-64 `hl-node` #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Coordinates**: ELF virtual addresses; bounds are exact `.eh_frame` FDEs (`tools/fde_extents.py`)
- **Build**: `rustc 1.95.0 (59807616e 2026-04-14)`, `--release --offline --locked`, `opt-level = 3`, `overflow-checks = true`, `lto = "thin"`, harness `l1` crate `codegen-units = 256`, `#![forbid(unsafe_code)]`
- **Public dependencies**: indexmap 2.10.0, hashbrown 0.15.4 and equivalent 1.0.2, unmodified, from `src/node115-risk-spot-hold-release/vendor`
- **Claim status**: observation for the byte comparisons; all names and field meanings are inferences. The `identity` gate stays `false`.

## Bounded question

Can the dossier FDEs `0x25da0b0`, `0x2ef3f00`, `0x3d1a200`, `0x3dafb40` and `0x433d6f0`, and the neighbouring `0x433d850`, `0x433d390` and `0x433d550`, be reproduced from independently authored Rust?

## Result

8 complete FDEs / 2,579 B, 0 non-relocation differences: 7 first-party (2,242 B) and 1 sysroot generic (337 B, tagged `rust-alloc`, not first-party credit).

| FDE | Bytes | Raw-equal | Reloc sites | Reconstruction |
| --- | ---: | ---: | ---: | --- |
| `0x25da0b0..0x25da1fa` | 330 | 314 | 4 | `order_type_from_wire`: order type with its trigger price checked |
| `0x2ef3f00..0x2ef404d` | 333 | 309 | 6 | closure of `max_sizes_with_close`: size limits including the reducible position |
| `0x3d1a200..0x3d1a2b4` | 180 | 158 | 6 | `outcome_scale`: 1000 when a pair's base is an outcome token, else 0 |
| `0x3dafb40..0x3dafc91` | 337 | 297 | 10 | `Vec::from_iter` over encoded perp assets paired with empty rows |
| `0x433d390..0x433d548` | 440 | 426 | 4 | `check_new_user`: permission gate, then admit a known user or one under the user-count limit (added 2026-12-22) |
| `0x433d550..0x433d6e3` | 403 | 389 | 4 | `check_amount`: permission gate, then bound an amount by the user total and a system-address balance (added 2026-12-22) |
| `0x433d6f0..0x433d843` | 339 | 304 | 9 | `add_total`: add an amount to a user's running total |
| `0x433d850..0x433d929` | 217 | 199 | 5 | `sub_total`: take an amount from a user's running total (added 2026-12-22) |

## Observed semantics

- `0x25da0b0`: a limit order type (tag 2 at `+0x09`) is copied through. For a trigger, the asset must belong to this dex (`asset / 10_000` equals `+0x50`, index in range; `perp_meta.rs:163:38`) and have at most 6 size decimals (`287:28`). The price is divided by `10^(2 + sz_decimals)`. A remainder or a zero quotient is error `0x69`; otherwise the quotient replaces the price and the result tag is `0x1a2`.
- `0x2ef3f00`: calls `0x447fe90` for two sizes, passing `|position| + 1` behind tag bytes `1, 0`, then `0x4483860` for a pair of which only the second is used. If the argument side opposes the position (1 for a positive position, 0 for a negative one), the candidate is `|position|` minus that second value; otherwise it is 0. Each returned size is raised to the candidate. Every conversion to `i64` is checked (`qtys/mod.rs:848:1`).
- `0x3d1a200`: the side table at `SpotMeta + 0x48` is an `IndexMap` keyed by token index (entries `+0x48`, SipHash keys `+0x80`/`+0x88`), which fills the 72 bytes batches 2 and 3 left opaque. A hit yields 1000 whatever the value is.
- `0x3dafb40`: each element is `pdi * 10_000 + index` with checked multiplication and addition (`asset/pdi.rs:32:14`), then 32 zero-state bytes.
- `0x433d6f0`: `IndexMap<[u8; 20], u64>` entry insertion with a zero default. An overflowing addition reports through `0x4524e40` (`qtys/mod.rs:833:1`) and then saturates.
- `0x433d850`: the same map. The user is passed by value: the key is hashed from the caller's copy (`0x4717440`) and then copied for the entry. A missing user, or an amount larger than the total, leaves the map unchanged; a total that reaches zero is removed with `swap_remove_entry` (`0x4718410`); otherwise the difference is stored. It has no panic location. Its three callers (`0x2c41bd3`, `0x55945ba`, `0x559d96a`, through GOT slot `0x64e7bf8`) are dex-registry leads; it is kept under assets with `add_total`. Scratch builds written as `if let Entry::Occupied` or `match` kept a dead `Entry` tag store and did not match (not in the log); the `let ... else` form in `volume.rs` does.
- `0x433d390`, `0x433d550` (observed): both copy the 20-byte user to the stack and run the same gate on a 0x510-byte state element. When the option at `+0x378` is present and the hybrid book at `+0x408` is present (niche: `i64::MIN + 1` absent, `i64::MIN` B-tree, otherwise sorted deque of 22-byte entries), the user must be in the book (B-tree search `0x35bea90`, deque binary search `0x455ada0`) with value byte 0 not 2 and byte 1 non-zero, else error tag `0x19d`. `0x433d390` then returns `Ok` (tag `0x1a2`) if the totals `IndexMap` holds the user (one-entry fast path, hash `0x4717440`, probe `0x3ee63c0`) or its length is below the `u64` at `+0x18` of the fourth argument, else `0x19a`. `0x433d550` builds the address `0x40, 0 x 11, be64(state+0x50)`, passes a copy to the GOT callee `0x64e5078`, and returns `0x34` when the amount exceeds `min(total, that result)` (no total gives 0). Both are reached only through GOT slots `0x64e7be8`/`0x64e7bf0`, from the same three callers as `0x433d850`. Names and field meanings are inferences.
