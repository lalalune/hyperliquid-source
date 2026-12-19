# RE-009 #11359: compact Locus children under root slot 0 (Context, scalars, qus)

- Component ID: `abci`, hl-node #115 root inputs under #11359 (synchronization and validation with the real formats).
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, 105,896,032 bytes, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Claim status: observation for the bindings below (re-derived from the ELF by `verify.py`); independently authored Rust for the readers; slot 0, slot 31 and every root-level gate remain open.
- Scope included: the per-child report for root slot 0 (Locus), with readers for Locus children 0 `ctx` (all thirteen Context inputs), 5 `chn`, 6 `pdl`, 13 `hcm`, 14 `pmu` and 9 `qus`.
- Scope excluded: the other ten Locus children (`cls`, `scl`, `ftr`, `ust`, `uaR`, `blp`, `ctr`, `uac`, `vlt`, `msc`), slot 31 `hyper_evm`, any complete #115 state root, checkpoint authentication, certificates and replay.

## What changed

Before this change, root slot 0 was one opaque missing position in `Node115RootReport`. Its sixteen grouped Locus children had no readers in `hl-node`, and the four scalar children recovered in [RE-009-i11359-locus-scalar-root](../RE-009-i11359-locus-scalar-root/README.md) were a standalone crate.

`src/hl-node/src/checkpoint_root/locus.rs` now reads the Locus children from the compact image, in the order of the grouped visitor. `Node115RootReport::locus_children()` and `missing_locus_children()` expose all sixteen with their checkpoint keys. Slot 0 becomes a capture only when all sixteen children are known. Otherwise it stays missing, and `Display` names each missing child. For a zero compact image the report reads:

```text
... missing 2/59 slots [0] locus [31] hyper_evm; locus missing 10/16 children [0.1] cls [0.2] scl
[0.3] ftr [0.4] ust [0.7] uaR [0.8] blp [0.10] ctr [0.11] uac [0.12] vlt [0.15] msc
```

The local engine still reports all 59 slots and all 16 Locus children missing.

## Evidence

All coordinates are ELF VAs. `verify.py` authenticates the target, re-runs the three upstream verifiers listed below and re-derives these facts from `.text` bytes and `R_X86_64_RELATIVE` relocations:

| Fact | Binary evidence |
| --- | --- |
| Slot 0 groups 16 children in key order `ctx, cls, scl, ftr, ust, chn, pdl, uaR, blp, qus, ctr, uac, vlt, hcm, pmu, msc` | Descriptor `0x64a8160`, visitor `0x3d2a000`, constructor `0x3d29f50`. The table and setup streams are in [captures.tsv](../RE-009-node115-locus-context-root-captures/captures.tsv), re-derived by that packet's `verify.py`. |
| Each of the 29 Locus/Context descriptors binds the tabled visitor at `+0x18` and constructor at `+0x20` | Relocation addends, checked again here for all 29 rows |
| Context child order and offsets | Context visitor `0x43037c0` with 13 singleton slices ([captures.tsv](../RE-009-node115-locus-context-root-captures/captures.tsv) rows `0.0.0`-`0.0.12`) |
| qword inputs hash 8 LE bytes | Writer `0x14199b0`: `movq (%rdi)` at `0x14199b5`, capacity test `cmp $0x8` at `0x14199d2`, store at `0x14199dc`, `add $8` at `0x14199e0`. `round` and `system_nonce` use thunks `0x457d610` and `0x4303720`, each `jmp *0x64df530`, and that slot's addend is `0x14199b0`. |
| `use_system_nonce` hashes one byte | Writer `0x1419d40`: `movzbl (%rdi)` at `0x1419d45`, `cmp $0x1` at `0x1419d61`, `movb` at `0x1419d6b`, `incq` at `0x1419d6e` |
| `time`/`prev_time` (12 bytes at `+0x60`/`+0x6c`) use the clock leaf | `0x3d5e950` is `jmp *0x64df5a0`, and that slot's addend is `0x141b1e0`. This is the visitor already implemented for the standalone Exchange clocks (`clocks.rs`). |
| `hardfork` = branch (version `+0x18`, round `+0x20`); `tx_index` tests the low tag dword at `+0`, present gives (value `+8`, LE64 1), absent gives only child 1 = LE64 0 | [RE-009-node115-context-option-root-leaves](../RE-009-node115-context-option-root-leaves/README.md) (`0x4306e30`, `0x45146f0`, `0x41ae280`), re-run |
| `chn` `+0xb9a` and `pdl` `+0xb98` are 1-byte leaves; `hcm` `+0xb99` is a branch with child 0 = tag as LE64; `pmu` `+0xb90` is a LE64 leaf | [RE-009-i11359-locus-scalar-root](../RE-009-i11359-locus-scalar-root/README.md), re-run. `hl-node` now depends on that MIT crate instead of copying it. |
| `qus` is an Address set at `+0xb78` (root ID, height, count): child 0 is BLAKE3 over the 20-byte members in tree order, child 1 is the LE64 count; an empty set has only child 1 | Descriptor `0x6475a48`, visitor `0x4511e20`, constructor `0x450ed50` (relocations checked here). The member and count layout is from [RE-009-node115-rmp-locus-qus-root](../RE-009-node115-rmp-locus-qus-root/README.md). The node layout (keys at `8+20*i`, length at `+0xe6`) is the one already read by `address_sets.rs`, which is reused. |

`verify.py` also parses `locus.rs` and checks that the Rust Context reads its 13 inputs in table order, using the tabled visitor class (qword, pair, option, clock, byte), offset and width. It checks that the 16 Locus names match paths `0.0`-`0.15` and that the `qus` descriptor offset is `0xb78`. The verifier rejects 20 of 20 mutations: 12 descriptor visit/create addends, 7 source edits (swapped Context offsets, hardfork order, clock extent, bool offset, `qus` offset, swapped Locus names) and a widened byte-writer capacity test.

## Implementation and tests

The Rust is new MIT code in `locus.rs`. It reuses `clocks::clock`, `address_sets::subtree` (now `pub(super)`), `node115-locus-scalar-root` and the `node115-abci` BLAKE3/reduction types. A child is `None` (unknown) unless its reader succeeded. Local admission rejects a `tx_index` low tag dword other than 0 or 1 and a `use_system_nonce` byte other than 0 or 1. Such a value makes only `ctx` unknown. This is fixture admission, not a claim about the native visitor. As before, an invalid scalar tag makes all four scalar children unknown.

`src/hl-node/tests/checkpoint_locus.rs` (9 tests) derives each expected Context leaf from the visitor class and offset in the pinned `captures.tsv`, not from the implementation's constants. The tests cover:

- table order of the 16 names;
- the six known children on a zero image and the exact `Display` text;
- distinct non-palindromic values in all 13 Context inputs, with two calendar-checked clocks (2000-02-29 23:59:59 and 1969-12-31 00:00:01, flag nibble set);
- a one-byte mutation of each Context input, which changes only that Context child (12 inputs; `height` is pinned by restore admission);
- present-zero against absent `tx_index`, the ignored payload when absent and the ignored upper tag dword;
- invalid tag and bool values, which leave only `ctx` unknown;
- hardfork version before round;
- scalar widths;
- the `qus` member stream and count, missing nodes and counts of 10 and 12;
- the local engine's 16 missing children.

A unit test in `locus.rs` checks that slot 0 is published only when every child is present, and in native index order.

## Reproduce

From the repository root, on Linux x86-64 with Rust 1.95.0 and the pinned target:

```sh
python3 -B research/work-items/RE-009-i11359-compact-locus-context/verify.py
CARGO_TARGET_DIR=work/target cargo test --offline --manifest-path src/hl-node/Cargo.toml \
  --test checkpoint_locus --test checkpoint_root
CARGO_TARGET_DIR=work/target cargo test --offline --manifest-path src/hl-node/Cargo.toml \
  --lib checkpoint_root
```

`verify.py --cargo` runs the same tests. Output is retained in [offline.log](offline.log). This was static analysis only. No captured executable was run or emulated, and no network, chain data, key, signing or paid sync was involved.

## Results and limitations

- Locus children with readers: 6/16 (`ctx`, `chn`, `pdl`, `qus`, `hcm`, `pmu`). Previously 0/16 were integrated in `hl-node`.
- Root slots still missing for any compact image: 2/59 (0 `locus`, 31 `hyper_evm`). `compute_state_root` still refuses, so no #115 root value is produced or claimed.
- The Context values are hashed as stored in the compact image. Whether a given image is the pre- or post-startup-rewrite state, and any real H/H+1 values, are outside this unit.
- No byte-window registry change, and no progress gate is requested.

Next question: implement the next Locus child. `uac` (`+0x9b0`, visitor `0x46a5870`) and `uaR` (`+0x9f8`, visitor `0x3c52840`) both have rmp root packets (`RE-009-node115-rmp-locus-uac-root`, `RE-009-node115-rmp-locus-uar-root`) that fix their child layout. Their compact map layouts still need to be bound.
