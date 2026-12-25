# Copies of the participant rows of a fill (0x50a8630, 0x50a8b10)

- Component: action-wire; dependencies: none. Issues: #3912 #3929.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `eb14db107f`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 2 complete functions of the node (2,518 bytes, 2,438 equal without masking) equal functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x50a8630` | 1,239 | main-u4 | `perpetual participant row clone: <core::iter::adapters::cloned::Cloned<core::slice::iter::Iter<order_row_pairs::rows::Order<core::option::Option<order` |
| `0x50a8b10` | 1,279 | main-u4 | `spot participant row clone: <core::iter::adapters::cloned::Cloned<core::slice::iter::Iter<order_row_pairs::rows::Order<core::option::Option<order_row_` |

Builds: `main-u4` is `harness/Cargo.toml`, 4 units.

What the node code shows. Both functions take a slice cursor, step it by one row without an end check and write a deep copy of the row. That is `Cloned<slice::Iter<Row>>::next_unchecked`, which the standard library uses when an array `[Row; 2]` is cloned; each caller calls it twice in a row (for example 0x593a7a0 at 0x593acad and 0x593ad2d). The rows have 288 bytes (0x50a8630) and 296 bytes (0x50a8b10). The two types differ only in the first optional field: a tag and one number, or a tag and a 16-byte pair.

Fields of the 288-byte row, in declaration order as the order of the stores shows it (the 296-byte row has every offset after the first field 8 higher):

| Offset | Content |
| --- | --- |
| 0xf8 | 20-byte user |
| 0x00 | optional number |
| 0xf0 | number |
| 0x10 | optional number |
| 0x10c | optional 16 bytes |
| 0xb8 | optional record: user, number, vector of 32-byte rows |
| 0x30 | optional record (tag 2 = none): optional fee (user, number) at 0x30, two numbers at 0x90, optional record (user, vector of 32-byte rows, number) at 0x58, three numbers at 0xa0 |
| 0x20 | optional number |

Observed: offsets, sizes, tests, allocation sizes, order of loads and stores. Inferred: all names, which of the plain words are numbers of which unit, the grouping of the two inner records.

What decides the body: the field order of the two records with a vector (in one the vector comes last, in the other the user, the vector, the number), and that the middle record is generic over its first part and that part over its optional record, so that LLVM and not rustc inlines those clones. Payloads whose optional tag is tested are generic types with a derived clone. The layout is the one that rustc gives these declarations; nothing is fixed with `repr(C)`.

An earlier packet (RE-005-i3912-asset-neighbors) described both functions as copies of the participants of perpetual and spot fills and had bodies of another length.

Owner: action-wire rests on the function inventory only. The callers are order book and exchange code (0x593a7a0, 0x593b2f0, 0x5b02270); no string or panic location in the two functions names a source file.

Build device: unit count (4; also equal at 8 and 16).

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 5 referenced symbols: 2 not compiled by this harness; 1 equal body; 1 static or table; 1 import. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- The names are those of the harness, not of the node.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-005-node115-order-row-pairs/harness/Cargo.toml
python3 -B research/work-items/RE-005-node115-order-row-pairs/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
