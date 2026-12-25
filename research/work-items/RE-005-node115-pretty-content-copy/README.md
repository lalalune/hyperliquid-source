# RE-002 #11389 #3907: serde's private `Content` written as indented JSON, second copy (0x46f5570)

- Component: foundation; dependencies: vendored-crates. Issues: #11389, #3907.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `3d8b0c5484`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 1 complete function of the node (8,661 bytes, 7,895 equal without masking) equals functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x46f5570` | 8,661 | main | `<serde::private::ser::content::Content as serde_core::ser::Serialize>::serialize::<&mut serde_json::ser::Serializer<&mut alloc::vec::Vec<u8>, serde_js` |

Builds: `main` is `harness/Cargo.toml`, 2 units.

Observed:

- `0x46f5570` (8,661 B) writes one buffered value as indented JSON into a byte vector. It switches over the value kind: `true`/`false`, integers, floats, texts, bytes, `null`, unit and newtype variants, sequences, tuples, maps, records and record variants. It calls itself nine times for nested values, and it has a second switch for map keys, where numbers get quotes.
- It is a second copy of the matched function `0x5107960`.
- The record arms compare the name with `$serde_json::private::RawValue` and call `0x46f39b0` (`expected RawValue`), so serde_json is built with its raw-value feature.

Inferred: the type is serde 1.0.229's private `Content`, written by serde_json 1.0.154 (features `raw_value`, `unbounded_depth`) with itoa 1.0.11 and zmij 1.0.23.

`0x3d984d0` carries the registry label `BufMut::put_slice` for `Vec<u8>`; the harness calls `Vec::<u8>::extend_from_slice` there. The label is an example of a source that gives those bytes, not a contradiction: `put_slice` only forwards to `extend_from_slice`.

Build devices (not claims about the node): 2 codegen units and thin LTO for the program, 1 unit for zmij; a weighted method on `Vec<u8>`, which keeps the unit of `alloc::vec` apart, so that `extend_from_slice` stays a call; two methods on `PrettyFormatter` that give itoa's u32 and u64 writers a second caller in the unit of the JSON writers; the modules `variant` and `shown`, a compact writer of four integers and four function addresses as further users of the shared helpers.

What decided the match: without the raw-value feature `serialize_key::<str>` is smaller and gets inlined; itoa's integer writers cost 405 against a limit of 325, so they are inlined only where a unit has one caller.

Not claimed: which first-party type is written through this function.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 23 referenced symbols: 22 equal body; 1 import. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Panic locations in crates that the node builds from its own `z_vendor` copy (`serde_json/src/ser.rs`) have the file, line and column of the published version used here.

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- That a library function is equal does not show which first-party code calls it.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-005-node115-pretty-content-copy/harness/Cargo.toml
python3 -B research/work-items/RE-005-node115-pretty-content-copy/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
