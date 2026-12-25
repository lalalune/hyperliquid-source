# RE-004 (`#3908` Batch 10): node #115 cap, position count and dex scan FDEs

- **Component ID**: `assets` (GitHub issue `#3908`, `RE-004`)
- **Target**: Linux x86-64 `hl-node` #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Coordinates**: ELF virtual addresses; bounds are exact `.eh_frame` FDEs (`tools/fde_extents.py`)
- **Build**: `rustc 1.95.0 (59807616e 2026-04-14)`, `--release --offline --locked`, `opt-level = 3`, `overflow-checks = true`, `lto = "thin"`, harness `l1` crate `codegen-units = 256`, `tikv-jemallocator` 0.6.0 as global allocator from `src/node115-risk-spot-keyed-refresh/vendor`, harness crates `#![forbid(unsafe_code)]`
- **Claim status**: observation for the byte comparisons; all names and field meanings are inferences. The `identity` gate stays `false`.

## Bounded question

Can three small `assets` FDEs with `qtys`, `asset/pdi.rs` and `perp_meta.rs` panic locations be reproduced from independently authored Rust?

## Result

3 complete first-party FDEs / 1,247 B, 0 non-relocation differences, from 3 distinct compiled bodies.

| FDE | Bytes | Raw-equal | Reloc sites | Attribution | Reconstruction |
| --- | ---: | ---: | ---: | --- | --- |
| `0x2a91740..0x2a918e7` | 423 | 395 | 7 | first-party | `holding`: a positive amount held on a dex whose assets are all isolated |
| `0x4206f70..0x4207104` | 404 | 361 | 11 | first-party | `change`: keep a position count and a total in step with one position |
| `0x447c620..0x447c7c4` | 420 | 371 | 13 | first-party | `exceeded`: message when open interest passes a cap |

## Observed semantics

`exceeded` (`0x447c620`) returns an optional message:

- It adds a size to a signed open interest. On overflow it alerts (kind 0) and saturates. A size that does not fit in `i64` panics at `mod.rs:848:1`.
- It multiplies the sum by a price. The product is missing if the price does not fit in `i64` or the product overflows.
- If the product is missing or at least `0x28f5c28f5c28f5d`, and the word at `+0x378` of the state is `i64::MIN`, it alerts (kind 1) with the caller's location.
- If the product is below `0x199999999999999a`, it returns no message.
- Otherwise the message is `Asset open interest exceeded cap asset={} kind={}, oi={}`. The asset is shown unchanged up to 9,999, plus 100,000 up to 99,899,999, and as `u32::MAX` above that. The last value is the product / 1,000,000, or 0 if it is missing.

`change` (`0x4206f70`) takes an asset, an old and a new signed size:

- The count goes up by one, saturating, when the old size is zero and the new one is not. It goes down by one when the reverse holds and the count is not zero.
- If a totals map is given, the entry for the asset loses the absolute old size and gains the absolute new size. Each overflow alerts (kind 0) and saturates.
- If the context has a watcher at `+0x18` and the size changed, the watcher is called with the user, the asset and the new size.

`holding` (`0x2a91740`) returns nothing when the kind byte is 2, the dex index is below 110, the word at `+0x378` is not `i64::MIN`, and the user equals the 20 bytes at `+0x70` behind the pointer at `+0x4a0`. It also returns nothing when any asset of the dex has a zero byte at `+0x1c`. Otherwise it asks the function in GOT slot `0x64e7178` for an amount (arguments: dex, user, 4, byte `+0x509`) and returns the dex index with that amount if it is positive.

The harness also builds `held` (`0x3c118e0`, 386 B). `RE-010-node115-base-entry-ntl-identity` registered that FDE first, so it is not claimed here. It reads the first token of a spot pair and the user's balances, or a lazily built empty set if the user has none. It returns the third word of that token's row, or 0. The result is always present.

## Modelling assumptions

- In `exceeded`, the range up to 9,999 is tested through `u16::try_from` and the plus-100,000 arm is marked with `cold_path`. With a plain comparison 2 bytes differ, and without the cold mark the body is 409 B in the forms tried. Neither is evidence of the original source.
- In `change`, the in-place addition and the addition it calls are both `#[inline(always)]`. Without that the body is 406 B.
- In `holding`, the user comparison lives in its own module and takes the user by value. The target copies the 20 bytes to the stack before comparing them.
- In `held`, the lookup has its own method that picks the row first and reads the word afterwards. Other forms give 378 B or 381 B instead of 386 B.
- `quantity_alert`, `amount`, `Kind`'s `Display`, the map searches, the map entry calls and the watcher are call boundaries. Their bodies are stand-ins and are not claimed as matches.

## Limitations

Relocation targets are not placed: calls, GOT slots, strings, constants and `Location` pointers are masked. The panic locations, the message text and the 1,000,000 divisor (`0x4599a0`) were read separately from the target. Nothing here was executed from the captured binary.

## Replay

```sh
p=research/work-items/RE-004-i3908-b10-cap-count-scan-and-amount
PYTHONDONTWRITEBYTECODE=1 python3 "$p/census.py" --verify --rebuild
(cd "$p" && sha256sum -c MANIFEST.sha256)
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v tests.test_assets_i3908_b10_cap_count_scan_and_amount_115
```

The rebuild compiles the vendored jemalloc C source, so it needs `make` and a C compiler.

Negative controls in the test module: a flipped non-relocation byte in each window, a shifted FDE bound and a foreign dependency tag must each fail verification. Output: [offline.log](offline.log).

## Operand content (2026-12-22)

The windows are byte-equal outside relocation fields. The operand-content audit (tools/operand_audit_115.py) compares the constants, strings, statics and panic locations behind each relocation with what node 115 loads. Before this change the harness named invented panic files (scan.rs, qty.rs). It now reports the locations node 115 has: l1/src/perp_meta.rs:163:38 (asset lookup unwrap), l1/src/asset/pdi.rs:32:14 (asset id encoding), l1/src/qtys/mod.rs:832:1 (signed-size arithmetic alerts, one macro invocation) and :848:1 (u64 to i64 conversion). They sit in harness files named after the node files, whose other lines are not recovered; lines and columns are set by padding. The bodies are unchanged (census rebuild: Verified 3 complete FDEs, 3 first-party (1247 B, raw_equal=1127 B / 90.38%)). offline.log holds the build, the audit and the census rebuild.

Follow-up (2026-12-22): tools/panic_locations_115.py reads every Location that #115 loads in the windows. The signed-size Add and Sub alerts of 0x4206f70 and 0x447c620 are at l1/src/qtys/impl_sz.rs:39:1 (one macro invocation for both impls); only the add-assign stays at l1/src/qtys/mod.rs:832:1. The harness now has that split; census rebuild unchanged, 7 of 7 first-party locations covered (offline.log).
