# Collection of an owned set of 0x30-byte members (0x3d6d960)

- Component: foundation; dependencies: rust-alloc. Issues: #11390, #3916.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `f1295aee66`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 1 complete function of the node (721 bytes, 666 equal without masking) equals functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x3d6d960` | 721 | main-u8 | `<alloc::vec::Vec<set_member_collect::Member> as alloc::vec::spec_from_iter_nested::SpecFromIterNested<set_member_collect::Member, alloc::collections::` |

Builds: `main-u8` is `harness/Cargo.toml`, 8 units.

`0x3d6d960` (721 bytes) turns an owned `BTreeSet` of 0x30-byte members into a `Vec` of them: `set.into_iter().collect()`. Its only caller is `0x446c200` (24,065 bytes, not rebuilt yet).

Observed in the node code: the length is read at +0x40 of the owning iterator, one buffer of length * 0x30 bytes is allocated (no minimum of four rows), each step calls `IntoIter::dying_next` and reads the member at stride 0x30 from the start of the leaf, so there is no value beside the key; the first word of a member is a tag, and the value 2 there ends the loop, so valid tags are 0 and 1; the remaining 0x28 bytes are copied whole; nothing is dropped per member.

Inferred: the member type. `Member` is a stand-in with the right size, tag range and no drop glue; the real field types are not known.

Build devices: `walk_owned` is a second user of the owning iterator. The case is built with the unit count in cases.json (found by a sweep); other counts were not all equal or not checked one by one.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 7 referenced symbols: 3 equal body; 2 not compiled by this harness; 1 different body; 1 static or table. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `<alloc::collections::btree::map::IntoIter<set_member_collect::Member, alloc::collections::` | `0x39109c0` | alloc (rustc-1.95.0-sysroot) _ZN5alloc11collections5btree3map25IntoIter$LT$K$C$V (RE-002-node115-l1map-drop-layouts) | different body: 958 bytes built, 938 in the node |

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- That a library function is equal does not show which first-party code calls it.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-002-node115-set-member-collect/harness/Cargo.toml
python3 -B research/work-items/RE-002-node115-set-member-collect/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
