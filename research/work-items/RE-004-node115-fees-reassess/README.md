# Daily change of the fee rates (Exchange::reassess_fees) in both state layouts

- Component: fees; dependencies: none. Issues: #3913 #3929.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `5506de94ef`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 2 complete functions of the node (6,134 bytes, 5,838 equal without masking) equal functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x54c6f10` | 3,067 | main | `<fees_reassess::reassess::Exchange<fees_reassess::reassess::Extended>>::reassess_fees` |
| `0x54c7b10` | 3,067 | main | `<fees_reassess::reassess::Exchange<fees_reassess::reassess::Plain>>::reassess_fees` |

Builds: `main` is `harness/Cargo.toml`, 5 units, flags `['--cfg', 'f0', '--cfg', 'f2', '--cfg', 'f3']`.

**What the functions do (observed in the node).** `0x54c6f10` and `0x54c7b10` have the same instructions and differ only in the state layout: the vector of dex states is at +0x1330 or +0x7c0, the fee tracker and the chain byte (+0x170a or +0xb9a) move with it.

1. The daily volume of one optional asset (tag +0x80, id +0x88) is read from the ring-or-tree map at +0x590.
2. The change is due if the date of the argument is before the date at +0x60. When the chain byte is 2, a different minute of the day is enough.
3. The 14-day volume of the spot state at +0x80 (`0x5b012a0`) is doubled when a flag of the tracker (+0x13f4 or +0x884) is set. The 14-day volume of every perp dex (`0x5b015a0`, 0x510-byte rows) is added; with chain byte 2 only the ids 0, 18, 44, 53, 55, 58, 59, 60, 108 and 109 count.
4. A parallel search (`0x5b33240`, `0x5b33d50`) returns the changes by address; `0x4dbfd70` sorts them into a map.
5. For each change (0x98 bytes) the user entry gets the 15 new rates. If the change carries a settlement flag, the pending credit of token 0 is either added to the credited amount (flag set) or collected, the pending field becomes 0 and the date is stored.
6. A collected sum other than 0 is added to the map at +0x5b0 under key 0.

Every checked addition reports an overflow through `0x4524e40` and then saturates.

The rows and the source names of the two volume readers in RE-004-node115-rolling-window-twins were swapped until 2026-12-25 and are corrected: `0x5b012a0` is called with the spot state, `0x5b015a0` with the rows of the perp dexes. `src/node115-fees/src/selection.rs` and RE-004-node115-volume-maker-lane-115 read them the same way as this packet.

**Inferred.** All names, the meaning of "credited", "pending" and "settle", and the element types behind the four stubs (`rolling_vlm` twice, `collect_rows`, `into_map`). The stubs have the node's call signature, not its body; their call targets are bound to the addresses above.

**Build devices.** Five codegen units, three filler functions (`f0`, `f2`, `f3` in `users.rs`), a second user of the user map's hash (`remove`), `#[inline(never)]` on the four stubs, and the allocator with the overflow report in a second crate. The address of the map is taken once before the map is consumed, which orders four loads. The addition of the pending amount is a function with two reference parameters (`book`). LLVM then keeps an alias-scope marker in front of the two loads, so the load of the pending amount is not hoisted out of the branch, and the sum has the node's operand order. None of this is a claim about the node's own source.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 20 referenced symbols: 12 different body; 6 equal body; 1 static or table; 1 not compiled by this harness. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `<indexmap::map::IndexMap<fees_reassess::reassess::Address, fees_reassess::reassess::UserRo` | `0x4ef4560` | indexmap (1.9.3,2.5.0) _ZN8indexmap3map25IndexMap$LT$K$C$V$C$S$GT$4hash17h7e1814 (RE-002-node115-indexmap-hash-calls-link) | different body: 388 bytes built, 363 in the node |
| `fees_reassess::reassess::collect_rows::<fees_reassess::reassess::Plain>` | `0x5b33240` | ReassessFees Rayon collect_extended (RE-010-node115-reassess-collect) | different body: 46 bytes built, 929 in the node |
| `fees_reassess::reassess::collect_rows::<fees_reassess::reassess::Plain>` | `0x5b33d50` | ReassessFees Rayon collect_extended (RE-001-i3906-foundation-relocations-wave6) | different body: 46 bytes built, 929 in the node |
| `<fees_reassess::reassess::Dex>::rolling_vlm` | `0x5b015a0` | rolling_vlm_window of a perpetual dex row, 0x510 bytes (RE-004-node115-rolling-window-twins) | different body: 33 bytes built, 753 in the node |
| `<indexmap::map::core::RefMut<fees_reassess::reassess::Address, fees_reassess::reassess::Us` | `0x4ef4ce0` | indexmap (2.7.1) _ZN8indexmap3map4core19RefMut$LT$K$C$V$GT$13insert_unique17hdbd (RE-002-node115-indexmap-wave21-unique-link) | different body: 1047 bytes built, 1048 in the node |
| `<node115_base::l1_map::Entry<u64, fees_reassess::wei::Wei>>::or_default` | `0x4da6840` | foundation _ZN17foundation_l1_map18Entry$LT$K$C$V$GT$10or_default17h0d1f1420ff9a (RE-001-node115-l1map-dispatch-references) | different body: 225 bytes built, 206 in the node |
| `<node115_base::l1_map::Entry<u64, fees_reassess::reassess::Credits>>::or_default` | `0x3f14bc0` | foundation _ZN17foundation_l1_map18Entry$LT$K$C$V$GT$10or_default17h0a257cb6eec7 (RE-001-node115-l1map-dispatch-references) | different body: 275 bytes built, 265 in the node |
| `<fees_reassess::reassess::Spot>::rolling_vlm` | `0x5b012a0` | rolling_vlm_window of the spot state, Exchange +0x80 (RE-004-node115-rolling-window-twins) | different body: 33 bytes built, 753 in the node |
| `<node115_base::l1_map::L1Map<u64, fees_reassess::wei::Wei>>::entry` | `0x4dc0cd0` | foundation L1Map entry (RE-001-node115-foundation-map-lookup) | different body: 919 bytes built, 995 in the node |
| `<node115_base::l1_map::L1Map<u64, fees_reassess::reassess::Credits>>::entry` | `0x3cd7aa0` | foundation L1Map<u64, [u64; 6]>::entry [src/node115-base/src/l1_map.rs verbatim; (RE-008-node115-l1map-entry-layouts) | different body: 919 bytes built, 985 in the node |
| `fees_reassess::reassess::into_map` | `0x4dbfd70` | ReassessFees upper for 48-byte rows (RE-010-i3924-action-dispatch-relocations-wave2) | different body: 118 bytes built, 275 in the node |
| `outside::overflow` | `0x4524e40` | foundation overflow_event::overflow_event (RE-001-node115-overflow-event-identit (RE-001-node115-overflow-event-identity) | different body: 16 bytes built, 369 in the node |

Panic locations in first-party files: the node names `l1/src/qtys/impl_ntl.rs:682:1`, `l1/src/qtys/mod.rs:835:1`; the harness has its own file and line there.

Panic locations in crates that the node builds from its own `z_vendor` copy (`hashbrown-0.15.2/src/raw/mod.rs`, `indexmap/src/map/core.rs`, `indexmap/src/map/core/entry.rs`) have the file, line and column of the published version used here.

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- The names are those of the harness, not of the node.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-004-node115-fees-reassess/harness/Cargo.toml
python3 -B research/work-items/RE-004-node115-fees-reassess/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
