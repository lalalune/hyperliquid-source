# Split of signed balance changes into two maps (0x3f10c10)

- Component: risk; dependencies: none. Issues: #3916.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `aa428ed327`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 1 complete function of the node (703 bytes, 656 equal without masking) equals functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x3f10c10` | 703 | main-u6 | `Split of signed balance changes into two maps (0x3f10c10)` |

Builds: `main-u6` is `harness/Cargo.toml`, 6 units.

`0x3f10c10` (703 bytes) takes a map of signed changes and a second map by value and returns a pair of maps.

Observed in the node code:

* result pointer in rdi, two maps of 0x20 bytes in rsi and rdx, the result is 0x40 bytes: a new map at +0x00, the second argument moved to +0x20. The first argument is dropped at the end;
* both forms of the map are read: ring (capacity word, pointer, head, length; rows of 0x10 bytes) and tree (tag i64::MIN);
* a change of zero is skipped. A negative change x is inserted into the new map with the same key and the value -x, where i64::MIN gives i64::MAX (`cmove`);
* a positive change is multiplied by 100 without sign; an overflow skips the row. The product is added to the value of the key in the second map (entry 0x3cd0da0, or_default 0x3f14f20). An overflowing sum is reported through 0x4524e40 with location l1/src/qtys/mod.rs:835:1 and gives u64::MAX.

Inferred: all names, that the keys are tokens and the values amounts, and that the factor 100 converts between two units. The value types of the maps are 8-byte stand-ins.

What decided the match: the rows are visited with `iter().for_each(closure)` with early returns in the closure. A `for` loop with the same body compiles to a second and third copy of the loop head (`cmp rdi, 2`), because its common latch block stands elsewhere. The product uses `overflowing_mul` and an `if`; `checked_mul` marks the overflow as unlikely and changes the register of the factor.

Build devices (not claims about the node): 6 codegen units; the `Filler` functions that give four units weight; the functions `rows`, `last_key`, `total`, `tree_rows`, `tree_pairs`, `drops` and `keep` as further users of the maps, so that the tree iterator, the lookup and the drop glue stay out of line; `inline(never)` on the map methods that the node calls; the crate `base` with a stand-in for the overflow report.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 12 referenced symbols: 6 different body; 4 equal body; 1 static or table; 1 not compiled by this harness. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `core::ptr::drop_in_place::<balance_change_split::l1_map::L1Map<u64, balance_change_split::` | `0x3f461b0` | core (rustc-1.95.0-sysroot) _ZN4core3ptr209drop_in_place$LT$hl_w20_unb_probe..De (RE-002-node115-wave20-enum-link) | different body: 39 bytes built, 155 in the node |
| `core::ptr::drop_in_place::<balance_change_split::l1_map::L1Map<u64, balance_change_split::` | `0x3f25ec0` | core (rustc-1.95.0-sysroot) _ZN4core3ptr209drop_in_place$LT$hl_w20_unb_probe..De (RE-002-node115-wave20-enum-link) | different body: 39 bytes built, 155 in the node |
| `<balance_change_split::l1_map::Entry<u64, balance_change_split::Wei>>::or_default` | `0x3f14f20` | foundation base/src/l1_map Entry::or_default monomorphization (RE-012-node115-wa (RE-001-node115-l1map-dispatch-references) | different body: 168 bytes built, 206 in the node |
| `<balance_change_split::l1_map::L1Map<u64, balance_change_split::Wei>>::entry` | `0x3cd0da0` | foundation L1Map entry (RE-001-node115-foundation-map-lookup) | different body: 504 bytes built, 995 in the node |
| `<balance_change_split::l1_map::L1Map<u64, balance_change_split::Taken>>::insert` | `0x3cde300` | foundation L1Map<u64, u64>::insert [layout stand-in types] (RE-001-i3906-foundation-relocations-wave3) | different body: 89 bytes built, 1085 in the node |
| `base::overflow_event` | `0x4524e40` | foundation overflow_event::overflow_event (RE-001-node115-overflow-event-identit (RE-001-node115-overflow-event-identity) | different body: 60 bytes built, 369 in the node |

Panic locations in first-party files: the node names `l1/src/qtys/mod.rs:835:1`; the harness has its own file and line there.

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- The names are those of the harness, not of the node.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-007-node115-balance-change-split/harness/Cargo.toml
python3 -B research/work-items/RE-007-node115-balance-change-split/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
