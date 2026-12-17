# RE-005 · RE-010 `Action` serializer harness, default features at 16 codegen units

Issue #3912, component `action-wire`. Linux x86-64 `artifacts/node/115/hl-node` #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are original ELF
virtual addresses. The captured node was only read, never executed.

## Result

RE-010 (`research/work-items/RE-010-alt-action-serializers`) compiles one clean-room description
of the `Action` payload types (`src/node115-alt-trading-action-serialize`) under eleven build
settings. Its default-feature settings use 24, 15, 12, 6, 3 and 2 codegen units. This
packet compiles the same committed source once more with default features and **16** codegen
units. It runs the RE-010 `search()` unchanged: bytes equal outside relocation fields, string
literals and jump tables at each operand equal to the compiled ones, and functions without such
evidence accepted only through an accepted caller that calls them at that place.

The search accepts 3,326 functions. **10 of them (4,324 bytes) are registered by no other
packet**, and this packet registers them as `action-wire` windows. They are relocation-qualified
whole `.text` FDEs. 4,072 of the 4,324 bytes are equal in place, and the rest are relocation
fields.

| Start | Bytes | Evidence | Type |
| --- | ---: | --- | --- |
| 0x28e6be0 | 281 | literals | `vote_global::Window` |
| 0x28e6d00 | 462 | caller 0x227fb30 | `vote_global::Window` |
| 0x2d42920 | 522 | caller 0x2218b20 | `types::SubBuilder` |
| 0x2d42fa0 | 281 | literals | `types::SubBuilder` |
| 0x36acf70 | 522 | caller 0x414c740 | `types::SubBuilder` |
| 0x46c9d50 | 536 | caller 0x419bf60 | `types::CancelByCloid` |
| 0x51a0260 | 536 | caller 0x52f19c0 | `types::CancelByCloid` |
| 0x53afaa0 | 462 | caller 0x530f280 | `vote_global::Window` |
| 0x53cd030 | 200 | caller 0x4d86d80 | `TestnetReassessFeesAction` |
| 0x5933740 | 522 | caller 0x5282f40 | `types::SubBuilder` |

These are different serializer instantiations (formats and crates) of the same payload types.
Each one was matched from its own compiled body, not copied from another target function.
The per-function equal-byte counts are in `offline.log`.

`comparison.json` also stores the 8 accepted callers that establish the caller-evidence rows.
Other packets already register those 8, and this packet does not count or register them. The
replay (`rebuild.py` without arguments) checks all 18 records again with the RE-010 `measure()`.

## Layout dependence

Cargo hashes the checkout path into crate names, and rustc orders equal codegen units by
name. As RE-010 describes, a small part of the result therefore depends on the path. The packet
builds through one fixed symlink, `/tmp/node115-re005-i3912-twins-a`, so every checkout gives the
same record. A second clean build through that path reproduces the 18 stored records
(`offline.log`). Controls through three other paths (`--path`, also in `offline.log`)
report 4, 10 and 7 of these functions (paths b, c and d). Every function they report is one of the registered 10.

## Not claimed

- No new source: the payload types and the harness are those of RE-010, unchanged.
- The indented JSON arms of the `Action` serializer at 0x36aef70 (for example `CWithdrawAction`
  at 0x44b04c0) and the arms of the owned-buffer MessagePack copy at 0x36b3f80 are not matched
  here. They remain unregistered.
- No gate in `research/progress.json` changes.

## Reproduce

```sh
P=research/work-items/RE-005-i3912-alt-serializers-u16
python3 $P/rebuild.py
python3 $P/rebuild.py --build work/i3912/alt-u16-build
python3 -m unittest tests/test_action_wire_i3912_alt_serializers_u16_115.py
```

The first command replays the records against #115. The second is a clean build that must give
the same records; its directory must be new or empty. rustc 1.95.0, `x86_64-unknown-linux-gnu`,
opt-level 3, overflow checks, ThinLTO, 16 codegen units, offline with the vendored crates that the
RE-010 harness pins.
