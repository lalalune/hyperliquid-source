# RE-010 #3914: node #115 spot tick-size helper 0x3be2a50 matches outside relocation fields

Status: **matches outside relocation fields** for one complete `.eh_frame` FDE, 0x3be2a50..0x3be2d77 (807 B).
`verify.py` rebuilds the probe twice with rustc 1.95.0 and compares: 767/767 non-relocation bytes equal, 10
relocation fields (40 B) masked. Raw log: `offline.log`. This is one new byte window (the extent was not in the
registry before this packet). It does not claim the rest of `spot_meta.rs` or the original source text.

## Observations (from the target ELF, checked by `verify.py`)

- Caller: the ladder builder 0x38bddf0 (packet `RE-010-node115-ladder-identity`) calls this function directly
  with `(rdi = &self, rsi = asset index, rdx = px)`; it returns a `u64`.
- Panic `Location` records referenced by the body: `l1/src/spot_meta.rs:590:25` (asset index bounds check),
  `l1/src/spot_meta.rs:119:33` (one `Option::unwrap` site shared by both token lookups),
  `l1/src/spot_meta.rs:1055:9` (`u8` subtraction overflow) and
  `/home/ubuntu/hl/code_Mainnet/z_vendor/indexmap/src/map.rs:762:26` (entries index in `IndexMap::get`).
  Line 762 column 26 is `&self.as_entries()[i]` in `IndexMap::get` of indexmap 2.10.0. Of the published
  sources checked (2.0.0, 2.1.0, 2.2.6, 2.3.0, 2.4.0, 2.5.0, 2.6.0, 2.7.0, 2.7.1, 2.8.0, 2.9.0, 2.10.0,
  2.11.0, 2.12.0; command and output in `offline.log`), only 2.10.0 has that line there.
- Direct calls: 0x47172c0 (SipHash-1-3 `RandomState` hash of one `u64`; takes k0, k1 and the key by value)
  and 0x3ed2180 (`IndexMapCore::get_index_of` probe loop, 24-byte buckets, key at +8).
- GOT calls: `core::option::unwrap_failed`, `core::panicking::panic_bounds_check` (twice),
  `panic_const_sub_overflow`.

## Behaviour the bytes show (read from the disassembly, confirmed by the rebuild)

1. `asset = &self.assets[idx]` (32-byte records, Vec at self+0x0).
2. If the `IndexMap<u64, 8-byte value>` at self+0x48 contains `asset.field0`, return 1000.
3. Otherwise `t = 10^max(0, digits(px) - 5)`: 1 below 100,000, 10 below 1,000,000, ..., 10^15 for
   px >= 10^19 (five significant figures).
4. `e = tokens[asset.field8].byte0x49 - tokens[asset.field0].byte0x48` (`u8`, overflow checked; tokens are
   0x158-byte records, Vec at self+0x18).
5. Return `min(t, 10^e)` when `10u64.checked_pow(e)` succeeds, else `t`.

## Reconstruction recipe (what identity needed)

- `probe/`: cargo, thin LTO, 16 CGUs, opt-level 3, overflow checks, jemalloc-style global allocator stand-in
  (same recipe as the ladder packet); `indexmap = "=2.10.0"`, `hashbrown = "=0.15.2"`, pinned in
  `Cargo.lock` and built `--offline --locked`, so these crates must already be in the cargo cache.
- Inlining context: other `IndexMap<u64, _>`, `IndexSet<u64>` and std `HashMap<u64, _>` users in the same
  binary keep the hash and the probe loop out of line while `get`/`get_index_of` inline into the helper, as in
  the target. Without them the helper is 699 B (control `main_minimal`).
- Tick table: an outer `if px < 100_000 { 1 } else { ... }`, nested `if px >= 10^k` levels and a final
  `if px < 10^19` select reproduce the mix of `jb`/`jbe` compares and the `(10^k - 1) + 1` constant sharing
  seen in the target. Field offsets come from `repr(C)` layouts; names are descriptive, not recovered.
- Token decimals: a `token(i) -> &Token { tokens.get(i).unwrap() }` helper called twice inside one
  subtraction gives the shared unwrap site and the target load order.

## Negative controls (`verify.py --controls`, output in `offline.log`)

| control | change | size (target 807) | raw differing bytes |
|---|---|---|---|
| asc_lt | flat ascending `px < 10^k` chain | 801 | n/a |
| desc_ge | flat descending `px >= 10^k` chain | 767 | n/a |
| seq | sequential `if px >= 10^k { t = .. }` (selects) | 807 | 362 |
| nest_l | nested `>=` without the `< 100_000` guard | 807 | 42 |
| option_helper | `?`-based helper with one outer unwrap | 807 | 59 |
| main_minimal | no other IndexMap/HashMap users | 699 | n/a |

Raw differing byte counts include the relocation-field bytes, which always differ between the two ELFs.

## Unknowns

- The original source text, field names and the exact way the tick table is written are not recovered; only a
  form that compiles to the same bytes.
- The meaning of the map at self+0x48 (assets whose tick is fixed at 1000) and of token bytes 0x48/0x49
  (a decimals pair) is inferred from use, not from names.
- Callees 0x47172c0 and 0x3ed2180 are not claimed by this packet.

Replay: `python3 research/work-items/RE-010-node115-tick-size-identity/verify.py` (add `--controls` for the
table above). Test: `tests/test_l1_shared_tick_size_115.py`.

## Second linked probe layout

On an offline +1.95.0 rebuild the old replay failed on `records.json`.
[layout.log](layout.log) gives the signed little-endian i32s from both
probe bodies and node #115. For four panic Locations and four GOT calls, the new
probe displacement is exactly 16 less than the archived value. Both direct
calls keep their displacements. All 767 bytes outside these ten fields agree.
Both bodies have 767 raw-equal bytes. The source of the layout shift remains open.

Run `python3 -B research/work-items/RE-010-node115-tick-size-identity/verify.py` from the root.
Both builds must agree before the comparison. Normal replay checks the
probe destinations, accepts only the two measured body hashes and requires
the exact field deltas and report digest for the second layout. It repeats
the comparison and all 15 original controls on the archived candidate.
The registered `body.bin`, `records.json`, target and masks are unchanged.
No captured execution or new coverage.

## Owner (2026-12-18)

The window was registered under l1-shared. Its own Locations are in l1/src/spot_meta.rs, which research/components.json
gives to assets, so the registry entry is now component assets (id unchanged). See RE-001-node115-function-owners/moved-windows.tsv.
