# Pretty JSON element writer of the price source key (0x26095c0, 0x5114130)

- Component: foundation; dependencies: vendored-crates. Issues: #11389, #3907.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `38370c9a02`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 2 complete functions of the node (3,932 bytes, 3,652 equal without masking) equal functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x26095c0` | 1,966 | main | `<serde_json::ser::Compound<&mut alloc::vec::Vec<u8>, serde_json::ser::PrettyFormatter> as serde_core::ser::SerializeTuple>::serialize_element::<&json_` |
| `0x5114130` | 1,966 | main | `<serde_json::ser::Compound<&mut alloc::vec::Vec<u8>, serde_json::ser::PrettyFormatter> as serde_core::ser::SerializeTuple>::serialize_element::<&json_` |

Builds: `main` is `harness/Cargo.toml`, 3 units.

## What the functions do

Both functions (1,966 bytes each) write one element of an array through serde_json 1.0.154's `PrettyFormatter` into a `Vec<u8>`: a newline or
",\n", the indentation, then a key of 16 bytes. They are two copies of one instance, each with three callers: 0x2533cd0, 0x2546240 and 0x258c8b0,
and 0x501b430, 0x503d570 and 0x50495f0, the sequence writers of maps with this key (RE-002-node115-json-nested-l1map-seq).

Observed in the node:

- The key is an enum with its tag in byte 0. Tag 0 is written as `{"s": X}`, tag 1 as `{"p": [N, Y]}`.
- X and Y are read at byte 1, N is a u64 at 8. X is written by 0x2751c50 ("nativePx", "usdtUsdcPx"), Y by 0x22e3a20 ("Mark", "Spot", "ExternalPerp").
- The array form starts with a call of `serialize_tuple_variant` (0x2506410, variant name length 1, length 2) and ends with a call of
  `SerializeTupleVariant::end` (0x262c280). Both are shared with 0x26019f0, the writer of serde's buffered content.
- The object form is in line, with the string writer 0x25bf330 for its key.

Inferred: the type names (they follow RE-008-node115-oracle-key-json-writers), and that N is a newtype of u64 and not a plain u64 (see below).

## What decided the match

- N as a newtype (`AssetId(u64)`): with a plain u64 the node's load of the writer and the load of N come out in the other order, two instructions
  each, and the rest is equal.
- `serialize_element::<AssetId>` and the newtype's own `serialize` have their address taken. Without that LLVM passes N by value and loads it early.
- `other::OtherKey` is a second enum with tuple variants. It keeps `serialize_tuple_variant` and `SerializeTupleVariant::end` separate functions
  that are local to the unit, so that the unused arguments (type name, variant index) are dropped as in the node. Its empty variant keeps the length an argument.
- The two inner enums live in a module with weight, so that their writers stay calls.
- Build devices, which say nothing about the node's own source: 3 codegen units, the fillers `f0`, `f1` and `kinds::heavy`, the users in `other` and `rows`,
  and the stand-in map `rows::Map` (a tree and a ring behind an iterator of its own type).

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 18 referenced symbols: 17 equal body; 1 import. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Panic locations in crates that the node builds from its own `z_vendor` copy (`serde_json/src/ser.rs`) have the file, line and column of the published version used here.

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- That a library function is equal does not show which first-party code calls it.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-002-node115-json-price-key-element/harness/Cargo.toml
python3 -B research/work-items/RE-002-node115-json-price-key-element/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
