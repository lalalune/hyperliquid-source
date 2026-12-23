# RE-010 · Central SpotUser membership handler (`0x2ceb570`)

Action-dispatch #3924. Target: Linux x86-64 node #115 (`artifacts/node/115/hl-node`),
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All addresses are linked ELF virtual addresses with exclusive ends. No acceptance gate changes.

## Observations

- Complete `.eh_frame` FDE: `0x2ceb570..0x2ceb8f5` (901 bytes), CIE `zR`, no LSDA.
- Call sites in `#115`:
  - Central router `0x2bdbaa0` at `0x2bdc71d` (`movzbl 0x8(%r12), %esi; ...; call 0x2ceb570`).
  - Central wrapper `0x2c12c10` at `0x2c12f19` (`movzbl %bpl, %esi; ...; call 0x2ceb570`).
- Companion timed and recording copies (`0x59da050`, `0x59d9db0`, 657 B each) are registered in
  [RE-010-node115-dispatch-high-spot-user](../RE-010-node115-dispatch-high-spot-user/README.md).
  This packet covers the remaining central copy (`0x2ceb570`), completing all three router copies.
- The six relocation destinations decoded from `#115` are:
  - `+0x06f`, `+0x1e3`, `+0x314` (`R_X86_64_GOTPCREL`, addend `-4`): GOT slot `0x64dfb50`,
    which `.rela.dyn` binds via `R_X86_64_GLOB_DAT` to `memcmp`.
  - `+0x10a` (`R_X86_64_PLT32`, addend `-4`): `0x24cd450` (FDE `0x24cd450..0x24cd62d`, 477 B;
    registered as `node115-dep-action-dispatch-locate-24cd450`).
  - `+0x246` (`R_X86_64_PLT32`, addend `-4`): `0x243f0e0` (FDE `0x243f0e0..0x243f259`, 377 B;
    registered as `node115-coll-w12-243f0e0`, `BTreeMap::remove`).
  - `+0x2a0` (`R_X86_64_PLT32`, addend `-4`): `0x26dc590` (FDE `0x26dc590..0x26dc6a5`, 277 B;
    registered as `node115-coll-w12-26dc590`, `VacantEntry::insert_entry`).

## Reconstruction and comparison

[send.rs](send.rs) is independently authored Rust compiled with `rustc +1.95.0`
(`--target x86_64-unknown-linux-gnu -C opt-level=3 -C overflow-checks=yes -C lto=thin -C codegen-units=16 --emit=obj`).
Compared to the 657 B timed/recording model, two build/source properties reproduce the 901 B central copy:

1. Calling private `send(&bool, User, &mut State)` directly allows LLVM `ArgumentPromotion`
   to pass the boolean in `%esi` without `zeroext`, reproducing the entry spill `mov %esi, 0xc(%rsp)`
   and `testb $1` / `cmpb $1` checks.
2. Defining the jemalloc `#[global_allocator]` shim (as in `RE-010-node115-zero-set-direct`)
   inlines `BTreeSet::insert` down to the B-tree search loop and `VacantEntry::insert_entry`
   (`0x26dc590`), matching the exact 901-byte FDE extent.

The committed source body [rebuilt.hex](rebuilt.hex) is the unplaced compiler object section
(zero target bytes written into it). Two independent clean builds produce identical bytes,
relocations, and `.eh_frame` CFI programs:

- Extent: **901 / 901 bytes**
- Raw-equal bytes: **877 / 901**
- Non-relocation equal bytes: **877 / 877** (0 differences outside the 6 declared 4-byte relocation fields)
- `.eh_frame` CFI operations: **identical** (no LSDA on either side)

## Negative controls

- `--cfg no_jemalloc` (omits the global allocator shim): builds to 636 B (`insert` not inlined), rejected.
- `--cfg inverted` (inverts the mode check): builds to 883 B, rejected.
- Single-bit flip in every byte (`901 / 901`): rejected.
- Swapping `lookup` and `remove` relocation symbols: rejected.

## Inferences, unknowns, and limits

- Type, field, and error variant names (`State`, `Error`, `Resp`, `Map`) are inferred models;
  the offsets (`+0x648`, `+0xa18`, `+0x42ac`) and error/response discriminants (`0x1c`, `0x108`,
  `0x147`, `0x148`, `14`, `15`) come directly from the `#115` instructions.
- `lookup` and `remove` are opaque ABI witnesses in `send.rs`; their `#115` targets are separately
  registered dependency windows and earn no first-party credit here.
- Whole-component data, linker placement, and remaining action-dispatch functions stay open;
  the `action-dispatch` identity gate remains `false`.

## Reproduce

```sh
python3 research/work-items/RE-010-node115-dispatch-central-spot-user/verify.py
python3 -m unittest tests/test_action_dispatch_central_spot_user_115.py -v
sha256sum -c research/work-items/RE-010-node115-dispatch-central-spot-user/MANIFEST.sha256
```

Raw command output is recorded in [offline.log](offline.log).
