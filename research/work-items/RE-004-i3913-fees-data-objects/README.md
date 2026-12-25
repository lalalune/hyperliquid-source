# RE-004 #3913: which data objects does fees code read that no compiled object covered?

- Component: `fees`. Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual addresses.
- Claim status: observation for extents and bytes, inference for owners and names. The node is read as data and never run.
- No gate is requested.

**Result.** 95 objects (2,207 bytes) are registered in [fees-data-objects.json](../../data-windows/fees-data-objects.json),
all raw-equal. When they were selected, 735 data addresses were named by registered first-party `fees` functions,
directly or through a GOT slot, and 101 of them lay in no data window. With this packet none does ([offline.log](offline.log)).

| Section | Owner tag | Objects | What they are |
| --- | --- | ---: | --- |
| `.rodata` | none | 67 | field names, `expecting` texts, format templates, constants, jump tables |
| `.rodata` | vendored-crates | 3 | chrono texts, a rayon assertion |
| `.data.rel.ro` | none | 9 | panic Locations in `l1/src`, an enum tag record, a string slice, vtables |
| `.data.rel.ro` | vendored-crates | 9 | panic Locations in rayon, indexmap and hashbrown |
| `.data.rel.ro` | rust-std | 1 | the `Once` closure vtable |
| `.data.rel.ro` | rust-core | 1 | one `&T` Debug vtable |
| `.data` | none | 5 | `LazyLock` statics of fees, foundation and staking |

## Method

[builds.py](builds.py) compiles 26 committed harnesses and sources with rustc 1.95.0, one at a time, plus one probe.
[objects115.py](objects115.py) compares them with the rules of
[RE-002-node115-data-objects](../RE-002-node115-data-objects/README.md):

1. A compiled function equals a registered node function outside its relocation fields. One of its relocations names a
   compiled data section, and the node's operand at the same field gives the address. Nothing is searched by content.
2. The extent and the bytes are those of the compiled input section, or of one entry of a merged section.
3. Pointer slots are zero in both files. Their addends are the node's `.rela.dyn` values, checked by
   `byte_progress.compare_data`, and the slots must be all slots of the range.
4. Jump-table cells are compiled label offsets, placed at the address of the matched function.
5. Strings that a kept object points to are kept too when no window covers them (one object, 0x5d2c93).

[records.json](records.json) has for each object the build, the compiled symbol and node function that place it, one
reading instruction, the slots and the basis of the owner. [data.bin](data.bin) holds the compiled bytes.

## What comes from the node

- All addresses, all slot addends (this is the relocation decision of 2026-12-17) and the function addresses in the jump tables.
- **The four `l1/src` Locations.** `compute.rs:45:42`, `fees.rs:259:57`, `raw_vlm.rs:17:21` and `scaled_vlm.rs:16:21`
  come from a probe that calls `Location::caller()` at a path, line and column read from the node. Equality confirms the
  record layout and the path text, not our source text at that line. The address comes from the matched function.
- The nine library Locations come from the vendored sources of rayon 1.10.0, indexmap 2.10.0 and hashbrown 0.15.2 with their paths
  remapped to the node's `z_vendor` folder. Their lines and columns are not taken from the node.

## Earlier work

[RE-004-node115-fees-data-objects](../RE-004-node115-fees-data-objects/README.md) compared many of these objects in December 2026 and
registered no window. Its [locations](../RE-004-node115-fees-data-objects/locations/README.md) builds give 0x6468b98, 0x6483fe0 and
0x6492e68 from a matched function. It left 0x6493610 open. This packet registers the windows.

## Owners

A `LazyLock` static belongs to the component of its registered initializer: 0x64f01c0 to `foundation` (build mode, 421 readers),
0x64fd9f8 to `staking`. A Location belongs to the library or component its file name states. Library texts and
vtables whose slots lead to registered library functions carry that library's tag. Everything else is tagged `fees`, because fees
code reads it. Merged constants and texts such as 0x458e50 are also read by other components.

## Limits

- Seven objects have a slot that leads to a function whose body in these builds is not the node's. For the vtables 0x64503a0, 0x64690b0
  and 0x646a1e0 the earlier packet (below) has builds in which the method body is equal too. For the statics 0x64f01c0, 0x64fd958,
  0x64fd9f8 and 0x64fda80 only their own bytes are equal; the initializer they point to is not established here.
- 0x929bf6 is one byte (`l`). Its evidence is the relocation that places it, not its content.
- The cross build replaces the linker and the C build of jemalloc ([linux.toml](linux.toml)). Five harnesses are built from a copy: two
  use the vendored indexmap 2.10.0 for the registry crate, two lock cc 1.14.0 and libc 0.2.191, which the compared
  functions do not use. `sub-builder` renames the type `BuilderShare` of the decoder harness to `SubBuilder`.
- Equal data does not prove type names. No function count changes.
- The file names that Locations point to were not checked for a data window.

## Reproduce

```sh
p=research/work-items/RE-004-i3913-fees-data-objects
python3 -B $p/objects115.py --check                 # a few seconds, no build
python3 tools/run_tests.py --only tests/test_fees_data_destinations_115.py
python3 -B $p/builds.py work/fees-data              # offline, about 5 minutes
python3 -B $p/objects115.py --select work/fees-data # rewrites records.json and data.bin
```
