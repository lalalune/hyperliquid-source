# Duplicate check of a new question (0x3c098e0)

- Component: foundation, risk; dependencies: rust-alloc. Issues: #3916.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `5af527c476`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 2 complete functions of the node (916 bytes, 849 equal without masking) equal functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x3c098e0` | 525 | main-u7 | `<question_checks::Registry>::check_new_question` |
| `0x3dc21d0` | 391 | main-u7 | `<alloc::vec::Vec<u64> as alloc::vec::spec_from_iter::SpecFromIter<u64, core::iter::adapters::copied::Copied<indexmap::map::iter::Keys<u64, question_ch` |

Builds: `main-u7` is `harness/Cargo.toml`, 7 units.

`0x3c098e0` (525 bytes) refuses a new outcome question whose name **and** description both equal those of a registered question. Arguments: result slot, registry, new question (observed: `String` at +0x00 and +0x18).

Observed in the node code:

* the pointer and length of both new strings are read first;
* the ids (`u64` keys, stride 0x78) of the index map at registry+0xd8 are collected into a `BTreeSet<u64>`; the set is walked with `btree_map::Iter::next`, which stays a call;
* each id is looked up again in the same map (single-entry case compared in place, otherwise hash and `get_index_of`); a missing id is skipped;
* name lengths, name bytes, description lengths and description bytes are compared in this order; a hit stores tag 0x191 with the static text "duplicate question" (18 bytes), otherwise the tag is 0x1a2;
* the set is freed on both ways and in the landing pad.

Inferred: the names of the types and methods, and the meaning of tag 0x1a2 as `Ok`.

The two strings are bound before the ids are collected, and the reference to the question map is taken between the collection and the walk. Without the second detail the only difference is the place of one `lea`/`mov` pair.

Build devices (not claims about the node): 7 codegen units (14 gives the same code; at 12 units `0x3c098e0` has 891 bytes and only `0x3dc21d0` is equal), the function `exercise` as another user of the `u64` maps so that hashing and lookup stay out of line, and the neighbouring checks of the registry in the same source file (`check_new_named_outcome` for 0x3c09590 is a model that is NOT equal yet and is not registered). `quote_tokens` and `check_zero_balances` are stand-in bodies for callees outside the compared function.

`0x3dc21d0` (391 bytes) is the collection of the keys of such a map into a `Vec<u64>`, which `BTreeSet::from_iter` starts with; it is library code that compiled equal in the same build.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 13 referenced symbols: 5 equal body; 3 different body; 2 not compiled by this harness; 1 same length; 1 static or table; 1 import. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `<indexmap::map::IndexMap<u64, question_checks::Question>>::hash::<u64>` | `0x47172c0` | indexmap (1.9.3,2.5.0) _ZN8indexmap3map25IndexMap$LT$K$C$V$C$S$GT$4hash17h19dee1 (RE-002-node115-indexmap-hash-calls-link) | different body: 355 bytes built, 371 in the node |
| `<alloc::collections::btree::set::BTreeSet<u64> as core::iter::traits::collect::FromIterato` | `0x451ef20` | alloc (rustc-1.95.0-sysroot) _ZN120_$LT$alloc..collections..btree..set..BTreeSet (RE-002-node115-hashbrown-collections-iterator-link) | different body: 306 bytes built, 307 in the node |
| `<alloc::collections::btree::map::BTreeMap<u64, alloc::collections::btree::set_val::SetValZ` | `0x392f8e0` | core (rustc-1.95.0-sysroot, std-only monomorphization; type arguments are a layo (RE-002-node115-sysroot-peer-relocations) | same length, 14 fixed bytes differ |
| `<alloc::collections::btree::map::Iter<u64, alloc::collections::btree::set_val::SetValZST> ` | `0x37c4aa0` | alloc (rustc-1.95.0-sysroot, std-only monomorphization; type arguments are a lay (RE-002-node115-sysroot-peer-relocations) | different body: 439 bytes built, 471 in the node |

Panic locations in crates that the node builds from its own `z_vendor` copy (`indexmap/src/map.rs`) have the file, line and column of the published version used here.

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- That a library function is equal does not show which first-party code calls it.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-007-node115-question-duplicate-check/harness/Cargo.toml
python3 -B research/work-items/RE-007-node115-question-duplicate-check/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
