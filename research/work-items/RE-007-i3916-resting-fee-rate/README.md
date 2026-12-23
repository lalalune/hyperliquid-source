# RE-007 perp resting-order fee rate (0x4487fa0), unmatched same-extent candidate

Risk 3916 lane, Linux x86-64 node 115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Addresses are ELF virtual addresses in hex.

| Function | Bytes | Equal outside relocation fields | Relocations |
| --- | ---: | ---: | --- |
| 4487fa0..44881ad | 525 | 466/473 | calls hash 47172c0, get_index_of 3ed2910, perp fee breakdown 3c15ba0; GOT sdallocx, panic_bounds_check; constants 1.0 (3), 5.0, 1e9, two u64-to-f64 masks; indexmap Location |

This is not a match. The build has the same length as node 115 and equals it
everywhere outside the 13 relocation fields except 7 bytes at +0x5b..+0x65:
the node emits `mov r13b, 1` before `movsd xmm1, [1.0]` (the default asset
setting, mode 1 and value 1.0), and this build emits the two instructions in
the other order. verify.py requires exactly these 7 bytes to differ, and maps
the 1.0 displacement to +0x62 in the node (+0x5f here) when it checks that
relocation.

[verify.py](verify.py) builds [src/main.rs](src/main.rs) twice with Rust 1.95.0
(ThinLTO, 16 codegen units, jemalloc, indexmap 2.10.0, hashbrown 0.15.4,
chrono 0.4.38), checks that both builds are identical, compares the function
with the target and checks each relocation destination (call FDEs, GOT slots,
constant bytes, the Location file, line and column). Eleven corrupted inputs
are rejected. The raw log is [offline.log](offline.log). The build remaps the
vendored indexmap directory to the path the node records in its Location.

## Observations

* Six indirect callers through GOT slot 64e5b18: 23f56e0, 23f57c5, 591209b,
  591217f, 5912a0b, 5912aef.
* Arguments: the 0x510-byte per-dex record and a 0x2e-byte order value passed
  by pointer: builder (+0), asset (+8), fee tracker (+0x10), user (+0x18..+0x2c),
  two bytes at +0x2c and +0x2d. All fields except the user are read at entry,
  which needs the destructuring `let OrderFee { .. } = order` of a by-value
  argument; the user is read at its use (destructuring it too adds an
  `add rax, 0x18`, 528 B).
* Pricing: `None` when the Option<String>-like field at +0x378 is None.
  Otherwise, when the enum at +0x408 holds its second dataless variant (niche
  value 0x8000000000000001), the asset's setting from the IndexMap at +0x3c0
  (copied whole, default {1.0, mode 1}); for any other variant {5.0, mode 0}.
  The copy makes the mode byte a plain load, so the node tests it against 3
  (the `Option<Limit>` niche) and gives `None` pricing for it. The pricing
  is (Some(value), mode == 0).
* The 0x40-byte request to 3c15ba0 has the spot request's shape (see
  RE-007-i3916-outcome-fee-preview): user, notional 1_000_000_000, the +0x2d
  byte, builder, the +0x2c byte, then the 0x18-byte pricing part.
* The result is the 0x88-byte fee breakdown. The function frees its builder
  share vector (explicit `drop`; without it the capacity test is two compares
  instead of `lea rax, [rsi*2]; test`) and returns the word at +0x60 as f64
  divided by 1e9.

## Tried for the swapped pair (no change)

Literal and declaration order of `Limit`, `AssetSetting` and the pricing
struct, a separate `Limit::default`, `unwrap_or`, `map_or`, `match` and
block forms of the lookup, early return or `match` on the dex kind, and
`if let` / `let-else` / `map_or` forms of the pricing.

## Limits

* Names are inferred, and the meaning of the two order bytes, the +0x378 field
  and the +0x408 variant is not established. Types other than the asset
  setting map come from RE-001-i3920-dexreg-asset-settings or are stand-ins
  with the right layout; `perp_fee_breakdown` is a stand-in body.
* The owners table has only a weak lead (crate:indexmap from the Location);
  risk inventories list the function. Registered as risk.

## Reproduce

    python3 research/work-items/RE-007-i3916-resting-fee-rate/verify.py
    python3 tools/run_tests.py --only tests/test_resting_fee_rate_115.py
