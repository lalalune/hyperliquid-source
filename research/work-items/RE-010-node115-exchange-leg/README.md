# RE-010 minimum notional for a single user leg

What does the caller at `0x2bb9fed` receive for an absent token, a tiny amount, or an arithmetic failure? The target is Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are unrebased ELF virtual addresses. Source base `043140db1f03cf49f10d462436a5f385ad28abb3` plus the local files identified in [validation.txt](validation.txt).

## Observations and reconstruction

The earlier `check_user_leg_min_wei` takes a precomputed minimum. [bole_position.rs](../../../src/exchange/src/bole_position.rs) reconstructs the lookup, side choice, conversions and visible return codes at `0x36939f0..0x3693bc1`. The callers at `0x2bb8c5c`, `0x2bb9fed`, `0x2c64228`, `0x548f2ed`, `0x55e0e2b` and `0x55e3128` all reference slot `0x64e7840`. The exchange crate uses the existing `node115-base::l1_map::L1Map` for the two representations observed here. This adds a path dependency to exchange and a dependency edge in the integrating node lockfile. The node already uses this base crate.

- The record index is at +0x58 for borrow and +0x78 for supply. The value words at +8 and +0x18 of the 32-byte user position are the corresponding share counts. A missing token returns 13. The tree uses the high-bit sentinel, node keys at +0x168, length at +0x1c2 and children at +0x1c8. The alternative is a sorted circular buffer of 40-byte entries. The call at `0x3693aaf` targets `0x455b7b0`. The real search symbol referenced by the compiled guard matches all 284 bytes. This search already has [dependency coverage](../RE-001-node115-foundation-map-search/README.md).
- At `0x3693b1d` the product is divided by 10^14. Borrow rounds up and supply rounds down. Failure to narrow gives 12. Zero wei returns 13 before reading token metadata. The nonzero path at `0x3693b7c` passes 100,000,000, token, the reserve price from +0x10, a rounding flag of one and the metadata pointer to `0x4217e60`.
- The threshold is the ceiling of 100,000,000 times 10^(wei decimals − size decimals) divided by the price. Token zero still reads its row. An unrepresentable threshold returns 12. The strict unsigned comparison at `0x3693b9e` selects 7 below the threshold and 13 on equality or above it. Only AL is consumed as the status.
- Metadata bounds and invalid powers reach the panic slot with locations `0x64768d8` and `0x6476a48`. For valid metadata and nonzero leg wei, price zero reaches a division fault at `0x63eff6f`. The Rust API exposes these abnormal paths as `LegFault`. The numeric status is separate from these faults. Native panic and signal delivery are not reconstructed.

[verify.py](verify.py) derives synthetic map bytes using the [user reply layout](../RE-004-bole-user-reply-115/README.md) and decodes the guard, wrapped search, decimal calculation and 128-bit division, including all four FDEs on exercised paths. Only the panic endpoint is contracted. [compare.rs](compare.rs) builds independent Rust maps. The synthetic native tree and Rust tree may have different shapes. The reader checks preserve the fixture bytes. There are 46 directed cases, 506 cases covering every split of an 11-row queue with both sides and all 23 query positions, and 4,096 seeded cases including trees up to 215 rows. The first and third value words remain opaque. No map mutation, liquidation sequence or larger caller is claimed.

## Independent object comparisons

[records.json](records.json) retains the raw 465-byte guard and the 879-byte release Rust function, plus call fields, decoded outcomes and nine rejected mutations. [earlier-guard.json](earlier-guard.json) keeps the initial 747-byte negative comparison before recovering the common decimal conversion. Both extents differ. The typed fault paths and the inlined threshold arithmetic remain part of the Rust guard. Neither result earns guard identity credit.

[identity.py](identity.py) compares the full 299-byte helper FDE at `0x4217e60..0x4217f8b`. The [layout probe](rounded.rs) uses the actual exchange scale and quotient code. Its nonzero price type constrains the probe to the ordinary division domain. The two decimal fields are at +0x48 and +0x49 in a 0x158-byte row. The checked nonzero power is based on the [validated claim-settlement conversion](../RE-010-node115-claim-settlement/README.md). The initial 304-byte helper with a checked power but no nonzero filter used a different final overflow branch.

Two independent builds agree on 279 / 299 raw bytes and 279 / 279 outside relocation fields. All five fields have width four and addend −4. The GOTPCREL operands at +0x4d, +0x11a and +0x127 resolve to the division helper and two calls to the unwrap failure handler. The PC32 operands at +0x114 and +0x121 select the two target locations in `l1/src/spot_meta.rs`. The probe's own source locations differ. [bindings.json](bindings.json) gives both locations, exact bindings and 11 negative controls. [rebuilt.hex](rebuilt.hex) holds the untouched source function. This comparison is attributed to assets, outside the selected 119 exchange FDEs. The two helper bodies, panic machinery and final link remain separate questions.

## Evidence

Change types: non-ui

Test results: [Local tests, versions and command output](validation.txt). Repository-wide failures remain outside the exchange checks.

Proof of change: Reproduce with `python3 -B research/work-items/RE-010-node115-exchange-leg/verify.py` and `python3 -B research/work-items/RE-010-node115-exchange-leg/identity.py` from the repository root. Rust 1.95.0 and cached locked dependencies are required. The scripts compare to archived results by default.

Runtime logs: [Offline comparisons](validation.txt) cover 4,648 guard cases with zero mismatches. The [earlier scaling replay](../RE-010-node115-exchange-transitions/scaling.json) preserved the exact same 12,006 inputs, outputs and baseline differences after refreshing only its local source digest. No captured executable or user state is used at runtime.


## Review fix, 2026-12-23 (assets lead)

Node 115 loads `l1/src/spot_meta.rs:119:33` (token row lookup unwrap) and `1206:57` (token scale unwrap) in 0x4217e60.
The probe had both in `rounded.rs`. They are now `spot_meta::token_row` and `spot_meta::token_scale` in
`l1/src/spot_meta.rs` (a `[path]` module placed on those lines and columns by padding; names provisional), and
`identity.py` passes `--remap-path-prefix PACKET/l1=l1` and records `data_equal: true` for both bindings (it compares the
built Location with the #115 one it already reads). rebuilt.hex is unchanged (279 / 299 raw equal, 0 non-relocation
differences); bindings.json changed only in these two source Locations. validation.txt has the commands and output.
