# Freeze height range check, second layout: 0x2bee670 and 0x54c9a90

Issue 3917, worker bridge-p01. Target: Linux x86-64 node 115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. Static ELF virtual addresses,
exclusive ends.

Two newly registered windows, 235 bytes each: [0x2bee670, 0x2bee75b) and [0x54c9a90, 0x54c9b7b).
They are relocation-qualified, not raw-equal. 211 of 211 bytes outside the 6 relocation fields are
equal (raw 211/235 and 213/235). Each field is bound to its #115 destination by role: the LazyLock
`Once` state and data, the init closure's FnMut vtable, a `Location`, and the
`Once::call` GOT slot. Omitting any field fails, and 29 single-byte flips in each body fail
(`offline.log`).

## Observations

- Both functions and the registered 0x54c9b80
  ([RE-011-node115-bridge-identity-batch-25](../RE-011-node115-bridge-identity-batch-25/)) reference the same
  LazyLock static (0x64f01c0/0x64f01d8), vtable 0x63fe250, Location 0x63fe278 and GOT slot 0x64df9f0.
  They differ only in the offset of the queued height: +0x10e8/+0x10f0 here, +0x1c58 in 0x54c9b80.
- The base height is read at +0x28. The window is base..=base.saturating_add(50_000), and the results are
  tagged 0x76 (out of range), 0x77 (already queued) or 0x1a2 (Ok).
- Each function has one caller: 0x2bee670 is called from 0x28cf299 in 0x28cd7a0, and 0x54c9a90 from 0x538e830
  in 0x538cd30. 0x54c9b80 is called from 0x5399650 in 0x5397b50. In
  `RE-001-node115-function-owners/owners.tsv.gz`, all three callers (44,573 to 45,860 B) are
  `lead component:dex-registry` by rule `inlined-location`.

## Source and attribution

`probe.rs` is the batch-25 source of 0x54c9b80 with the state padded so that the queued height is at +0x10e8.
It is built with rustc 1.95.0 (opt-level 3, overflow checks, thin LTO, 16 codegen units, no crates.io
dependencies). The std path is remapped to `/rustc/<commit>` as `RE-004-i3908-qtys-finite-clamp-scale/build.py` does, so that the
`Location` file name compares. rustc merges identical functions, so the probe defines one function. Both node
copies are compared against that one body; the node holds two copies with the same bytes and destinations.

The windows were first registered under `dex-registry`, the owner of their callers in the owner table (the
callers' inlined panic locations, not a location inside these functions). They are now registered under
`bridge`, like 0x54c9b80 from batch 25: all three are the same source function (`probe.rs` is the batch-25
source with only the state padding changed), and a function's owner follows its definition, not its callers.
[RE-007-i3920-dex-ownership-review](../RE-007-i3920-dex-ownership-review/README.md) also places the three
callers in `exchange` (`action/vote_global.rs` Locations, global vote callers), so no DEX owner remains.
The move is recorded in `RE-001-node115-function-owners/moved-windows.tsv`.

## Unknowns

Type, field and function names are stand-ins. The meaning of the queued height (a freeze or halt height) is an
inference from the shape. The result enum is modelled by its tags only.

## Reproduce

    python3 research/work-items/RE-011-i3917-freeze-height-10e8/verify.py
    python3 -m unittest tests.test_dex_registry_i3917_freeze_height_10e8_115
