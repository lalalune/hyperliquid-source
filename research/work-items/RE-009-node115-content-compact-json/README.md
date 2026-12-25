# Compact JSON writer of serde's buffered content

- Component: foundation; dependencies: vendored-crates. Issues: #3923, #11389.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `38370c9a02`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 2 complete functions of the node (9,600 bytes, 8,918 equal without masking) equal functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x26040b0` | 8,984 | main | `serde private Content::serialize for the compact serde_json writer over &mut Vec<u8>, byte array loop inlined (0x26040b0)` |
| `0x531bff0` | 616 | list | `Vec<T>::serialize for rmp-serde over the fallible buffer, 616 bytes (0x531bff0)` |

Builds: `main` is `harness/Cargo.toml`, 2 units, flags `['--cfg', 'w1', '--cfg', 'w2', '--cfg', 'w3', '--cfg', 'file', '--cfg', 'filepretty', '--cfg', 'more1', '--cfg', 'msgpack', '--cfg', 'raw', '--cfg', 'reserve', '--cfg', 'text', '--cfg', 'value']`; `list` is `harness/Cargo.toml`, 3 units, flags `['--cfg', 'w1', '--cfg', 'w2', '--cfg', 'w3', '--cfg', 'filepretty', '--cfg', 'grow', '--cfg', 'more1', '--cfg', 'more2', '--cfg', 'more3', '--cfg', 'msgpack', '--cfg', 'msgpack2', '--cfg', 'raw', '--cfg', 'reserve', '--cfg', 'text', '--cfg', 'text2', '--cfg', 'value']`.

### What the functions are

* 0x26040b0 (8,984 bytes): `Content::serialize` of serde's private buffer for internally tagged enums, for the compact serde_json writer over `&mut Vec<u8>`. It writes one buffered value: 28 kinds selected by the tag byte, numbers through itoa and zmij, strings through the escape helper, nested values by calling itself (14 sites), and the raw-value marker `$serde_json::private::RawValue`. Its callers in the node are the two serializers 0x25c4aa0 and 0x25cd230 that end a buffered tuple or struct variant of an action. A second copy, 0x5109b40 (RE-005-content-5109b40), writes the byte array through a separate function (0x50a3740); here that loop is inlined. The two copies also differ in tail merging: three arms that jump to the shared call of `Vec<u8>::extend_from_slice` at +0x51 here have their own call there (at +0x4a5, +0xd8c and +0x1045; 13 call sites against 10), and the common epilogue is placed elsewhere (return at +0x5e5 here, +0x1c5a there).
* 0x531bff0 (616 bytes): `Vec<T>::serialize` for the MessagePack writer over the fallible byte buffer. It writes the array length, or buffers the elements when the length is unknown, and calls the element writer 0x531e200 (3,449 bytes, still open) at two sites. Its callers are the writer of the `resps` enum of the replica message (0x4d6d450) and the hash helper 0x4e36af0. The element type of the harness, `Deploy`, is only an example of the same size.

### Observed and inferred

Observed: bytes, call targets, constants, the 17-byte error text "expected RawValue" for a raw-value field whose buffered value is not a string (+0x1f7f, sent to `Error::custom` 0x2e322d0); a field with another name gives a syntax error (code 0xa) through 0x5c54800 (+0x1f9e). Inferred: nothing about the action types; the records in `wire/` are examples that make the compiler produce the generic code.

### What decided the match

* `Vec<u8>::extend_from_slice` (0x2317660) must be in another codegen unit than the writer. Then the two stores of `true` and `false` share one call, as in the node. The filler `Weight for Vec<Mark>` (a method goes into the unit of its self type, here `alloc::vec`) keeps that unit apart.
* zmij is built in one unit, so its writer is inlined into `write_to_zmij_buffer` and the node's call to that wrapper stays. With an explicit 16 units the wrapper is inlined into the caller instead.

### Build devices

The filler above (cfg `w1`, `w2`, `w3`), extra record types and formats behind `cfg` names, 2 units for 0x26040b0 and 3 for 0x531bff0, one unit for zmij. The set of names was found by a search; none of it is a claim about the node.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 24 referenced symbols: 18 equal body; 2 different body; 2 not compiled by this harness; 1 static or table; 1 import. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `rmp::encode::write_array_len::<&mut rmp_serde::encode::FallibleWriter>` | `0x57ceba0` | rmp (0.8.14) _ZN3rmp6encode15write_array_len17h8c8a0d4422fbfa4aE (RE-002-node115-rmp-encode-link) | different body: 670 bytes built, 735 in the node |
| `core::iter::traits::iterator::Iterator::try_for_each::call::<&content_wire::deploy::Deploy` | `0x531e200` | nothing | different body: 4179 bytes built, 3449 in the node |

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- That a library function is equal does not show which first-party code calls it.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-009-node115-content-compact-json/harness/Cargo.toml
python3 -B research/work-items/RE-009-node115-content-compact-json/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
