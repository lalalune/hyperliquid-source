# RE-010 #3914: node #115 system-address balance test `0x3c0bdb0` matches outside relocation fields

Lane: l1-shared (#3914). Target: Linux x86-64 node #115 `hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Nothing here runs the node binary.

Component attribution: **risk**. The body reads the spot clearinghouse user states (+0x370) and sits next to `0x3c118e0` and the risk window 0x3c0de20; it has no Location of its own, so `l1/spot_clearinghouse/*` (risk) is the inferred owner. The window was first filed as l1-shared and moved to `research/byte-windows/fp-risk.json`.

## Result

`verify.py` rebuilds `harness/` twice with rustc 1.95.0 and compares the complete `.eh_frame` FDE
`0x3c0bdb0..0x3c0bf39` (393 B) with the rebuilt `sys_full_3c0bdb0`. Both builds are byte-identical to each other,
and **357/357 non-relocation bytes equal the target**. The 9 masked 4-byte fields are:

| offset | kind | target |
|---|---|---|
| +0x3a | PLT32 call | `0x4716cc0` (registered window `node115-w20-vendored-deps-4716cc0`, `IndexMap::get`); probe calls `IndexMap::get` |
| +0x40, +0x15c | PC32 `mov`/`lea` | Once state `0x64fd9a8` = LazyLock static + 0x50 (checked in both ELFs) |
| +0x52, +0x146 | PC32 `lea` | LazyLock static `0x64fd958`, first word relocated to init fn `0x3d25c00`; probe init is `SpotUserState::default` |
| +0xec | PLT32 call | `0x45584b0` (registered window `node115-foundation-map-search-45584b0`); probe calls `VecDeque::binary_search_by` |
| +0x163 | PC32 `lea` | Once closure vtable `0x6476b20` (drop none, size 8, align 8, two relocated call slots; same header in the probe) |
| +0x16a | PC32 `lea` | Location `0x6476b48` = `library/std/src/sync/once.rs:219:20` (same line/column in the probe) |
| +0x17d | GOTPCRELX call | GOT `0x64df9f0` -> `0x5c87d50`; probe slot -> `std::sys::sync::once::futex::Once::call` |

`verify.py` checks each field opcode and destination in both ELFs, flips 5 non-relocation bytes and drops each
differing mask to show that the comparison rejects both (`rejected_mutations` in `records.json`). The window is
registered as `node115-i3914-l1-shared-system-full-balance-3c0bdb0` in `research/byte-windows/fp-risk.json`; it
was not registered before (`overlaps.py` prints nothing). The callees and the LazyLock/Once shims are not credited.

## Observations (from the target bytes)

- One direct caller, `0x469f948` (no address-taken slot holds the function). The caller passes a token index that
  it then uses on 0x158-byte token rows.
- Signature: `rdi` = token (u64), `rsi` = `&SpotClearinghouse`; returns `al`.
- A 20-byte user key is built on the stack: byte 0 = `0x32`, bytes 1..12 = 0, bytes 12..20 = `bswap(token)`.
- `IndexMap::get(self + 0x370, &key)`; on `None` the LazyLock default at `0x64fd958` (shared with `0x3c118e0`)
  is forced.
- The same token (as the map key) selects a 24-byte balance from the dual VecDeque/BTreeMap token map; the
  result is `(!word0 | word1) == 0`, i.e. word0 == u64::MAX and word1 == 0; an absent balance gives false.

## Inferences

- With the `total_wei, hold_wei, entry_ntl` balance layout from `src/node115-risk-spot-hold-release`, the test is
  "the token system address still holds u64::MAX total with nothing on hold". The `0x32` prefix comes from the
  bytes; the function, type and field names are placeholders.

## Build recipe that matters

Same harness layout as `RE-010-node115-base-entry-ntl-identity` (lib at 256 CGUs + bin with vendored
`tikv-jemallocator`, thin LTO, vendored `indexmap` 2.10.0); the harness also contains that packet function, so
the LazyLock default has two users. Three source details decide the bytes (controls in `offline.log`):

- `user_state` must stay private: a `pub` inline accessor makes the static reachable from other crates, and
  every user then loads it through the GOT (observed while exploring, not kept as a control).
- the balance is copied with a default (`get(&token).copied().unwrap_or_default()`) and tested with
  `(!total | hold) == 0`; `controls/short_circuit.rs` (`Option` match with short-circuit and) gives 392 B.
- the address is a zeroed array with `a[0] = 0x32` and an element-wise copy loop of `to_be_bytes()`;
  `controls/literal_address.rs` (array literal) gives 393 B with differing store order.

## Unknowns

- What the `0x32`-prefixed address family denotes, and the real type, field and method names.
- Whether the test is written on the struct fields or on a comparable wrapper type.

## Replay

```
python3 research/work-items/RE-010-node115-system-full-balance-identity/verify.py --controls
python3 -m unittest tests/test_l1_shared_system_full_balance_115.py
```

The offline build needs the vendored crates under `src/` named in `harness/Cargo.toml` `[patch.crates-io]`.

## Relinks (2026-12-22)

A rebuild in another checkout links the probe with other data displacements (rel32 fields only; calls fixed).
The verifier then requires every byte outside the relocation fields to equal the archived body.bin, both direct
call fields unchanged, and the archived body's full comparison report to equal the fresh build's apart from
source_body_sha256. It keeps the archived body.bin and records.json, which the registry windows cite. See the
2026-12-22 entry in offline.log.
