RE-001 (3925): drop_in_place::<DepositOutput> at 0x44e1250
==========================================================

- Component `vaults`. Target Linux x86-64 node 115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual addresses.
- rustc 1.95.0 (59807616e 2026-04-14), opt-level 3, overflow checks, ThinLTO, 256 codegen units for the l1
  crate, `forbid(unsafe_code)`, chrono 0.4.38, tikv-jemallocator 0.6.0. Same workspace and profile as
  `RE-001-i3925-vaults-vault-drop-glue`. The only source change is the `DepositOutput` enum in
  `harness/base/src/vault.rs`. In batch 2 that enum was a placeholder.

Result
------

| FDE | Bytes | Raw-equal | Relocation bytes | Jump table |
| --- | --- | --- | --- | --- |
| `[0x44e1250, 0x44e13bb)` | 363 | 327 | 36 (9 fields) | `0x7d0004`, 24/24 entries equal |

One newly registered vaults window, 363 B, relocation-qualified (not raw-equal). No gate changes.

Observations (from `offline.log`)
---------------------------------

- `verify.py --rebuild` builds `harness/` and finds `core::ptr::drop_in_place::<DepositOutput>` at 363 B. The
  body matches the target at all 327 non-relocation bytes.
- Relocations: 8 resolve to the `_rjem_sdallocx` GOT slot `0x64df4a0`. The ninth is the `lea` of the jump
  table at `0x7d0004`. In the object file the table bytes are zero, and each of its 24 entries carries a PC32
  relocation to a label in the function. For every entry, the target value plus `0x7d0004` equals
  `0x44e1250` plus the rebuilt label offset.
- Negative controls: all 327 non-relocation bit flips, all 9 relocation offset shifts and truncation are
  rejected.
- Same-build controls: `Vault::new` (`0x44ae320`, 1,253 B, batch 2) and `drop_in_place::<Vault>`
  (`0x44e0b60`, 367 B) are still relocation-qualified with the new enum.
- `0x44e1250` has exactly one direct caller: `Vault::new` at `0x44ae7bf`. It drops the deposit result on the
  success path (see the batch-2 README).
- `control.py` swaps the field list of variant 15 and rebuilds:
  `(Option<u64>, String, String)` 363 B, matches; `(String, String, Option<u64>)` 363 B, matches (rustc
  reorders fields); `(u64, u64, String, String)`, `([u64; 2], String, String)` and
  `(Option<u32>, String, String)` 327 B, no match. The batch-2 placeholder enum gives 285 B, no match.
- The masked body also occurs in .text at `0x2c97170`, `0x51c1890`, `0x5631820` and `0x5b1c630`. Each is a
  complete 363-B FDE, calls only `0x64df4a0`, and has its own jump table (`0x60b434`, `0x91d8dc`, `0x9282d0`,
  `0x93d6c0`) whose 24 entries are label-equal to the rebuild (`records.json` `unclaimed_other_copies`).
  They have 18, 3, 35 and 1 direct call sites in 11, 3, 22 and 1 caller FDEs (`callers.py`), all of them
  unregistered (no window starts at any caller FDE); their owners are not established. **They are not registered here.**

Recovered layout (from the target drop arms)
--------------------------------------------

The discriminant is the niche in word 0, the capacity of the first String of the dataful variant 21. Variant
k is `0x8000000000000000 + k`, and `Result<DepositOutput, L1Err>::Err` takes the next niche, `+ 25` (batch 2).

| Variants | Owned data (offsets in the enum) |
| --- | --- |
| 0-7, 12, 13, 14 | nothing to drop |
| 11, 16-20, 22, 24 | String at +0x08 |
| 8, 9, 23 | Strings at +0x08, +0x20 |
| 10 | String at +0x08, `Vec<(String, u64)>` at +0x20 (32-B elements, String at element +0) |
| 15 | Strings at +0x18, +0x30, after a 16-byte field with no drop |
| 21 (dataful) | Strings at +0x00, +0x18, +0x30, +0x48, then 80 bytes with no drop (size 0xb0) |

Inferences
----------

- Variant 15 needs a 16-byte, 8-aligned field whose niche is larger than a String capacity niche (2^63), so
  rustc 1.95 places it before the Strings. `Option<u64>` (a u64-sized tag with valid range 0..=1) is such a
  field. Any two-variant enum with 8-byte payloads would work too, for example `Option<i64>`, `Option<f64>`
  or a private enum. The exact type is not determined.
- The no-drop payloads of variants 0-7, 12-14, the 80-byte tail of variant 21 and the `u64` in the variant-10
  element are modelled as `u64`s. The drop glue does not depend on them beyond size.
- Attribution: the caller is `Vault::new`, and the value comes from the vault deposit core (`0x44ae810`), so
  this copy is credited to vaults. The four other copies are probably the same type instantiated in other
  codegen units. Because their callers are not attributed and a different type with the same layout would
  also match, they stay unclaimed.

Unknowns
--------

- The variant names and the real no-drop field types.
- What the 25-variant type is (it looks like a response or event enum shared with other components).
- The `0x7d0004` jump table (96 B of .rodata) is checked but not registered as a data window.

Reproduce
---------

    python3 research/work-items/RE-001-i3925-vaults-deposit-output-drop/verify.py
    python3 research/work-items/RE-001-i3925-vaults-deposit-output-drop/verify.py --rebuild
    python3 research/work-items/RE-001-i3925-vaults-deposit-output-drop/control.py
    python3 research/work-items/RE-001-i3925-vaults-deposit-output-drop/register.py
    python3 tools/vaults_registry_i3925.py --overlaps
    python3 research/work-items/RE-001-i3925-vaults-deposit-output-drop/callers.py 0x44e1250 0x2c97170 0x51c1890 0x5631820 0x5b1c630
    python3 -m unittest tests/test_vaults_i3925_deposit_output_drop_115.py

`verify.py` without flags checks the committed body; `--rebuild` needs `cargo +1.95.0`; `register.py` is idempotent.
