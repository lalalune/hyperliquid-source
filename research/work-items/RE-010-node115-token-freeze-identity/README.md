# RE-010 #3914: node #115 token freeze-user toggle `0x3c4a580` matches outside relocation fields

Lane: l1-shared (#3914). Target: Linux x86-64 node #115 `hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Nothing here runs the node binary.

Component attribution: **assets**. The body is a `SpotMeta` method whose own Location is `l1/src/spot_meta.rs:125:37` (`l1/spot_meta.rs` pattern). The registry row was first filed as l1-shared and now carries `component: assets`.

## Result

`verify.py` rebuilds `harness/` twice with rustc 1.95.0 and compares the complete `.eh_frame` FDE
`0x3c4a580..0x3c4a730` (432 B) with the rebuilt `SpotMeta::set_frozen`. Both builds are byte-identical to each other,
and **404/404 non-relocation bytes equal the target**. The 7 masked 4-byte fields are:

| offset | kind | target |
|---|---|---|
| +0x48, +0x65 | PC32 `lea` | message bytes `exceeded user limit` (`0x7bc29c`) and `already revoked token freeze privilege` (`0x7bc2af`) |
| +0x88 | PLT32 call | `0x3903190` (registered window `node115-coll-w12-3903190`); probe calls `BTreeMap::remove` |
| +0xfa | GOTPCRELX call | GOT `0x64dfb50`, `R_X86_64_GLOB_DAT memcmp`; probe slot is also `memcmp` |
| +0x183 | PLT32 call | `0x3708fc0` (registered window `node115-coll-w12-3708fc0`); probe calls `VacantEntry::insert_entry` |
| +0x1a6 | PC32 `lea` | Location `0x64768f0` = `l1/src/spot_meta.rs:125:37` |
| +0x1ac | GOTPCRELX call | GOT `0x64df830` -> `0x1680c10`; probe slot -> `core::option::unwrap_failed` |

`verify.py` checks each field opcode and destination in both ELFs, checks the message text at both string
targets, flips 5 non-relocation bytes and drops each differing mask to show that the comparison rejects both
(`rejected_mutations` in `records.json`). The window is registered as
`node115-i3914-l1-shared-token-freeze-3c4a580` in `research/byte-windows.json`; it was not registered before.

## Observations (from the target bytes)

- Signature: `rdi` = 24-byte `Result<(), E>` return slot, `rsi` = `&mut SpotMeta`, `rdx` = token index,
  `rcx` = `&[u8; 20]` user, `r8b` = freeze flag.
- `tokens.get_mut(token).unwrap()` on 0x158-byte rows (`Vec` at meta +0x18; Location 125:37).
- The u32 tag at row +0x10 must be 1, else `Err` tag `0xee` with the 38-byte "already revoked token freeze privilege".
- freeze: a set length (row +0x28) above 999 gives `Err` `0xee` "exceeded user limit"; otherwise an inlined
  `BTreeSet<[u8; 20]>` search (20-byte keys, `memcmp`) and, if absent, an outlined `insert_entry` call.
- unfreeze: outlined `BTreeMap::remove(&set, user)`, result ignored.
- `Ok(())` writes tag `0x1a2` only, so the error enum has 418 variants (same shape as the nonce-check packet).

## Inferences

- The source is `BTreeSet::insert` / `BTreeSet::remove` on the token frozen-user set, guarded by a 1000-user cap.
- `FreezePrivilege`, `set_frozen` and the variant numbers `V0..V417` are placeholders, not recovered names.

## Build recipe that matters

The harness reuses the RE-004 i3908-b8 layout: a lib crate (`l1`, 256 CGUs) plus a bin crate with the vendored
`tikv-jemallocator` global allocator, `lto = "thin"`, `overflow-checks = true`. The control
`controls/entry_api.rs` (nightly `BTreeSet::entry(..).or_insert()`, built with `RUSTC_BOOTSTRAP=1`) gives 461 B,
not 432 B (see `offline.log`). Single-crate probe layouts tried while exploring are not part of this evidence.

## Unknowns

- The real enum and field names; the meaning of tag 0 at row +0x10.
- Whether the target key is `[u8; 20]` or a 20-byte newtype with the same `Ord` (the bytes do not distinguish them).

## Replay

```
python3 research/work-items/RE-010-node115-token-freeze-identity/verify.py --controls
python3 -m unittest tests/test_l1_shared_token_freeze_115.py
```

The offline build needs the vendored crates under `src/` named in `harness/Cargo.toml` `[patch.crates-io]`.

## Any link layout (2026-12-22)

A rebuild in another checkout gave a third layout (body 59f795f1...): strings -32, Location +512, memcmp and
unwrap slots +512 relative to the archive, calls fixed. The verifier no longer pins the second layout's digest. It
accepts a rebuilt body when every byte outside the listed rel32 fields equals the archived body, both calls are
unchanged and each group (strings, data, GOT) moves by one constant delta; the comparison against #115 must then
equal the archived one, as before. Location and GOT deltas must be multiples of 8 (8-byte objects). A lone
relocation field (the Location at +0x1a6) can still take any such value: its target is link-dependent and is not
part of the claim, which covers the bytes outside relocation fields. Result unchanged: 432 B, 404 equal outside relocations (offline.log).

## Second link layout

The original verifier failed the exact `records.json` check in a repeat
Rust 1.95.0 build. The 432-byte probe changed at 12 bytes in five existing
rel32 fields. Relative to the archived body, the two string displacements
increased by 2976, the Location displacement by 32912, and the memcmp and
unwrap slot displacements by 32952. Both direct calls stayed fixed. The
cause of the layout change remains open.

`replay.log` records both body hashes, the old and new displacements, and
the checks against #115. The verifier requires two identical builds, one
of these exact hashes, the recorded displacements and the original checks
on destinations, text and Location. It rechecks both comparisons against
the same target and requires identical reports except for the source
digest. The 404 unmasked bytes, seven masks, 12 rejection controls and
assets ownership remain unchanged. The registry and `--write` retain
the original body and report. `offline.log` retains the entry API control.
