# RE-010 #3914: node #115 base-token entry notional read `0x3c118e0` matches outside relocation fields

Lane: l1-shared (#3914). Target: Linux x86-64 node #115 `hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Nothing here runs the node binary.

Component attribution: **risk**. The body reads the spot clearinghouse user states (+0x370) and sits in the 0x3c0bdb0..0x3c11a62 cluster next to the risk window 0x3c0de20; its only own Location is an inlined `SpotMeta` index (`spot_meta.rs:590:25`), so `l1/spot_clearinghouse/*` (risk) is the inferred owner. The window was first filed as l1-shared and moved to `research/byte-windows/fp-risk.json`.

## Result

`verify.py` rebuilds `harness/` twice with rustc 1.95.0 and compares the complete `.eh_frame` FDE
`0x3c118e0..0x3c11a62` (386 B) with the rebuilt `SpotClearinghouse::base_entry_ntl_3c118e0`. Both builds are
byte-identical to each other, and **342/342 non-relocation bytes equal the target**. The 11 masked 4-byte fields are:

| offset | kind | target |
|---|---|---|
| +0x2d | PLT32 call | `0x4716cc0` (registered window `node115-w20-vendored-deps-4716cc0`, `IndexMap::get`); probe calls `IndexMap::get` |
| +0x33, +0x144 | PC32 `mov`/`lea` | Once state `0x64fd9a8` = LazyLock static + 0x50 (checked in both ELFs) |
| +0x45, +0x12f | PC32 `lea` | LazyLock static `0x64fd958`, first word relocated to init fn `0x3d25c00`; probe init is `SpotUserState::default` |
| +0xda | PLT32 call | `0x45584b0` (registered window `node115-foundation-map-search-45584b0`); probe calls `VecDeque::binary_search_by` |
| +0x14b | PC32 `lea` | Once closure vtable `0x6476b20` (drop none, size 8, align 8, two relocated call slots; same header in the probe) |
| +0x152 | PC32 `lea` | Location `0x6476b48` = `library/std/src/sync/once.rs:219:20` (same line/column in the probe) |
| +0x163 | GOTPCRELX call | GOT `0x64df9f0` -> `0x5c87d50`; probe slot -> `std::sys::sync::once::futex::Once::call` |
| +0x172 | PC32 `lea` | Location `0x6476678` = `l1/src/spot_meta.rs:590:25` |
| +0x17e | GOTPCRELX call | GOT `0x64df620` -> `0x1680cbf`; probe slot -> `core::panicking::panic_bounds_check` |

`verify.py` checks each field opcode and destination in both ELFs, flips 5 non-relocation bytes and drops each
differing mask to show that the comparison rejects both (`rejected_mutations` in `records.json`). The window is
registered as `node115-i3914-l1-shared-base-entry-ntl-3c118e0` in `research/byte-windows/fp-risk.json`; it was
not registered before (`overlaps.py` prints nothing). The callees and the LazyLock/Once shims are not credited here.

## Observations (from the target bytes)

- No direct callers. The only reference is the RELATIVE slot `0x64e5b68`, called indirectly (`call [rip+..]`) from
  6 sites: `0x241acaf`, `0x2c25b7f`, `0x555b5aa`, `0x555c76a`, `0x593c6e6`, `0x593d376`.
- Signature: `rdi` = `&SpotClearinghouse`, `rsi` = spot index, `rdx` = `&[u8; 20]` user; returns `rax` = 1 and
  `rdx` = value (an `Option<u64>` that is always `Some`).
- `spot_infos[spot]` bounds check (Vec ptr/len at self +0x18/+0x20, 32-byte rows, Location `spot_meta.rs:590:25`),
  base token = row word 0.
- `IndexMap::get(self + 0x370, user)`; on `None` the 80-byte LazyLock default at `0x64fd958` is forced.
- The per-user token map is an enum with niche `i64::MIN` in word 0: `BTreeMap<usize, _>` (root +8, height +0x10,
  inlined search over up to 11 keys, 24-byte values) or a `VecDeque<(usize, _)>` searched by the outlined
  `binary_search_by` and indexed with ring wrap-around.
- The returned word is value +0x10 of the 24-byte balance, or 0 when the token is absent.

## Inferences

- The balance is the `{total_wei, hold_wei, entry_ntl}` triple used in `src/node115-risk-spot-hold-release`, so the
  returned word is `entry_ntl`. That name, `base_entry_ntl_3c118e0`, `SpotUserState` and `SpotClearinghouse` are
  placeholders, not recovered names.

## Build recipe that matters

Same lib (256 CGUs) + bin (vendored `tikv-jemallocator`) layout as the token-freeze packet, with vendored
`indexmap` 2.10.0. The token must reach the map lookup **by value through an inlined helper**
(`state.entry_ntl(token)` taking `token: usize`), so the key spill slot shares the 16-byte frame with the Once
closure. The control `controls/direct_get.rs` (`balances.get(&token)` directly in the method) gives 391 B, not
386 B, with a 0x20-byte frame (see `offline.log`).

## Unknowns

- The real type, field and method names, and why the method returns `Option<u64>`.
- Whether the user key is `[u8; 20]` or a 20-byte newtype (the bytes do not distinguish them).

## Replay

```
python3 research/work-items/RE-010-node115-base-entry-ntl-identity/verify.py --controls
python3 -m unittest tests/test_l1_shared_base_entry_ntl_115.py
```

The offline build needs the vendored crates under `src/` named in `harness/Cargo.toml` `[patch.crates-io]`.

## Relinks (2026-12-22)

A rebuild in another checkout links the probe with other data displacements (rel32 fields only; calls fixed).
The verifier then requires every byte outside the relocation fields to equal the archived body.bin, both direct
call fields unchanged, and the archived body's full comparison report to equal the fresh build's apart from
source_body_sha256. It keeps the archived body.bin and records.json, which the registry windows cite. See the
2026-12-22 entry in offline.log.
