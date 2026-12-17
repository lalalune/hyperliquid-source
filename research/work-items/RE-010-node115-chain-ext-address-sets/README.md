# RE-010 #3914: byte identity of three node #115 address-set initialisers

Component `l1-shared` (issue #3914, gate `identity`). Target: Linux x86-64 node #115 `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. The binary is never executed.

## Result

`probe/` (one bin crate, no dependencies), built by `cargo +1.95.0 build --offline --locked --release` with
`opt-level = 2`, `lto = false`, 16 codegen units and overflow checks, produces three 968-byte functions `set1`,
`set2`, `set3`. Each equals its complete `.eh_frame` FDE in all 916 non-relocation bytes. Two builds are byte-identical.

| Window | FDE | Bytes | Equal non-relocation bytes |
| --- | --- | --- | --- |
| `node115-i3914-l1-shared-address-set-46e7ff0` | `0x46e7ff0..0x46e83b8` | 968 | 916/916 |
| `node115-i3914-l1-shared-address-set-46e83c0` | `0x46e83c0..0x46e8788` | 968 | 916/916 |
| `node115-i3914-l1-shared-address-set-46e87c0` | `0x46e87c0..0x46e8b88` | 968 | 916/916 |

These three windows (2,904 bytes) were not in the registry before this packet. The 52 masked bytes per function are
13 four-byte fields, at the same offsets in all three. `verify.py` checks each field on both sides:

| Offsets | Kind | Target | Probe |
| --- | --- | --- | --- |
| +0x6b, +0x171, +0x271, +0x381 | PLT32 call | `VacantEntry::insert_entry` `0x37090e0` (already registered as `node115-btl-37090e0`) | `insert_entry` instance |
| +0x3b6 | PLT32 call | `BTreeMap` drop `0x3935f50` (unwind cleanup) | `<BTreeMap as Drop>::drop` |
| +0x3be | PLT32 call | `_Unwind_Resume` PLT `0x63f0a50` | probe PLT |
| +0x89, +0x18f, +0x296 | REX_GOTPCRELX `mov r15, [rip]` | GOT slot `0x64dfb50` (GLOB_DAT `memcmp`) | GLOB_DAT `memcmp` slot |
| +0xd6, +0x1d6, +0x28f | PC32 `lea` | 20-byte keys 2..4 in `.rodata` | the same bytes of the probe constants |
| +0x3c4 | GOTPCRELX `call [rip]` | slot `0x64df4c0` (RELATIVE `0x1680cab`) | slot of `core::panicking::panic_in_cleanup` |

The first key of each set is stored with immediates; `verify.py` also checks those bytes against the probe constant.

## Observations

- Each function takes only a return slot and returns a 24-byte `BTreeMap` (root, height, length).
- It inserts four 20-byte keys one by one. The first insert goes straight to `insert_entry` with an empty-root handle.
  Each later insert searches the tree inline (node length at `+0xe6`, 20-byte keys from `+0x8`, edges at `+0xe8`,
  `memcmp` of length 20) and skips the insert when the key is found.
- No code calls the three functions directly. Their addresses are stored in `.data` at `0x64fdb30` (`0x46e83c0`),
  `0x64fdb50` (`0x46e7ff0`) and `0x64fdb70` (`0x46e87c0`) by RELATIVE relocations, 0x20 bytes apart.
- The third set contains `3c83a5ca…851a76` and `4dbf394d…cbaef4`. They are the inline constants A2 and A3 of the
  nonce admission wrapper `0x4228310` (packet `RE-010-node115-nonce-admit-wrapper-identity`).
- Negative control (in `offline.log`): the same probe at `opt-level = 3` gives 207-byte functions, not 968.

## Inferences

- Source shape: `let mut s = BTreeSet::new(); s.insert(K0); s.insert(K1); s.insert(K2); s.insert(K3); s` with each
  key a `const [u8; 20]`. Scratch builds with literal array arguments did not match; that result is not part of this packet.
- The crate that owns these functions is likely built at `opt-level = 2`: the target calls `insert_entry` out of line
  and inlines the search, which only the `opt-level = 2` build reproduces here.
- The 0x20-byte stride and stored function pointers are consistent with `static …: LazyLock<BTreeSet<[u8; 20]>> =
  LazyLock::new(setN)`. The probe does not reproduce the statics, so this is not verified.

## Unknowns

- The real names of the sets and of their key type, and what reads the three statics.
- Whether the opt-level 2 inference holds for the whole crate or only for these functions.

## Reproduce

```
python3 research/work-items/RE-010-node115-chain-ext-address-sets/verify.py
```

`--write` regenerates `records.json` and `body.bin`; without it the run fails on drift. `offline.log` is one run,
plus the opt-level 3 negative control.
