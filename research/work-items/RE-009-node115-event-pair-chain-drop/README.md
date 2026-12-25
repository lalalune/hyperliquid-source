# Drop glue of a chained pair of optional exchange event payloads (0x5b1b440)

- Component: foundation; dependencies: rust-core. Issues: #3923, #11390.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `e3779361ef`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 1 complete function of the node (521 bytes, 445 equal without masking) equals functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x5b1b440` | 521 | main-u2 | `core::ptr::drop_in_place::<Chain<option::IntoIter<X>, option::IntoIter<X>>>, X a 0x98-byte event payload enum` |

Builds: `main-u2` is `harness/Cargo.toml`, 2 units.

**What it is.** 0x5b1b440 drops two optional exchange-event payloads that lie next to each other (+0 and +0x98). Its only caller is the
landing pad of 0x5b6d600 (RE-010-node115-exchange-event-chain-extend-5b6d600: a vector of 0x2c8-byte events extended with
`a.into_iter().chain(b).map(Event::V7)`), so it is the drop glue of that iterator. The function itself was open; its unwind half 0x5b0df60 was
already matched (RE-001-node115-p08-small-drops) and is only called from here.

**Observed.**
- Each payload is 0x98 bytes and keeps its variant in the capacity niche of a `String` at +0: a plain capacity is the variant with four strings
  at +0, +0x20, +0x40 and +0x58; 0x8000000000000001 is the variant with strings at +8 and +0x20 and two trees at +0x40 and +0x58 (dropped by
  0x5242f10); 0x8000000000000000 and ..02 own nothing. ..03 and ..04 are the two empty states that `option::IntoIter` and `Chain` add.
- The normal path contains the code of both halves. Only the landing pad calls 0x5b0df60 for the second half.

**Inferred.** All names, the element types of the trees, and the fields that need no drop (padding here).

**What the source shape shows.** One use of the glue is cold (cleanup), two are not. LLVM's inliner sees the glue of one half first with a cost of
1275 against a threshold of 250 and then calls it three times. The node inlines both normal uses, so the glue was cheap when that was decided:
the glue of the two inner structs was still behind calls, because it has another user in the same codegen unit. ThinLTO flattens those calls
later, when `String` drops cost less. In the harness a second user of each inner struct's glue gives this at once.

**Build devices**: `keep` holds function pointers to the glue of the pair, of the two inner structs and of the tree; 2, 4, 8 and 16 codegen
units give the same body, 1 does not (the tree drop is inlined there).

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 5 referenced symbols: 2 equal body; 1 different body; 1 static or table; 1 not compiled by this harness. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `core::ptr::drop_in_place::<alloc::collections::btree::map::BTreeMap<u64, u64>>` | `0x5242f10` | core (rustc-1.95.0-sysroot, std-only monomorphization; type arguments are a layo (RE-002-node115-hashbrown-residual-containers-link) | different body: 845 bytes built, 730 in the node |

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- That a library function is equal does not show which first-party code calls it.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-009-node115-event-pair-chain-drop/harness/Cargo.toml
python3 -B research/work-items/RE-009-node115-event-pair-chain-drop/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
