# RE-002 #11389: buffered collections of (token, text) pairs, JSON and MessagePack error types

- Component: foundation; dependencies: vendored-crates. Issues: #11389.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `65dd58878d`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 2 complete functions of the node (3,193 bytes, 2,903 equal without masking) equal functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x2507300` | 1,663 | main | `<serde::private::ser::content::ContentSerializer<rmp_serde::encode::Error> as serde_core::ser::Serializer>::serialize_newtype_struct::<alloc::vec::Vec` |
| `0x250bad0` | 1,530 | main | `<serde::private::ser::content::ContentSerializer<serde_json::error::Error> as serde_core::ser::Serializer>::serialize_newtype_struct::<alloc::vec::Vec` |

Builds: `main` is `harness/Cargo.toml`, units as in its profile.

The two functions put a collection of (token, text) pairs into serde's private `Content` value, for `0x250bad0` with the JSON error type and for `0x2507300` with the MessagePack one. Both are `ContentSerializer::serialize_newtype_struct` of serde 1.0.229 with the name `UnvalidatedCollection`.

What the node code shows (observation): rows of 32 bytes, the token number at offset 0 and the text at offset 8; each row becomes a sequence of two 64-byte values, the text inside `UnvalidatedString`. The only difference from the registered copies `0x459d2a0` and `0x459e390` (RE-001-node115-content-action-fields) is that the token writer (`0x25d4db0` for the JSON one) gets the number itself, not its address.

Cause in this build: LLVM passes the loaded number when the token writer is local to its codegen unit and its address is not taken. The harness writes the token writer as a method of the serializer, so that rustc puts it into the unit of its callers, and uses it nowhere else. As an ordinary method of the token type it stays in another unit, and the build gives the registered copies.

Inferred: the names `Token`, `Unvalidated`, `Operation` and `Action`; the pair type is only an example with this layout. `UnvalidatedCollection`, `UnvalidatedString` and `Unvalidated` are strings of the node.

Build devices: 4 codegen units, `#[inline(never)]` on the token writer, a lower crate that buffers another record (it compiles the `grow_one` functions, which the node reaches through its address table), a small jemalloc interface crate `jem` copied from RE-002-i3929-sysroot-btree-fromiter-census. The harness reaches the private serializer only through derived code: a struct variant inside an internally tagged enum.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 12 referenced symbols: 9 equal body; 2 different body; 1 static or table. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `_rjem_je_malloc` | `0x6355830` | tikv-jemalloc-sys (0.6.1+5.3.0-1-ge13ca993e8ccb9ba9847cc330696e02839f328f7) _rje (RE-002-node115-jemalloc-source-link) | different body: 6 bytes built, 194 in the node |
| `_rjem_je_sdallocx` | `0x635de30` | tikv-jemalloc-sys (0.6.1+5.3.0-1-ge13ca993e8ccb9ba9847cc330696e02839f328f7) _rje (RE-002-node115-jemalloc-source-link) | different body: 6 bytes built, 165 in the node |

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- That a library function is equal does not show which first-party code calls it.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-002-node115-token-text-pair-content/harness/Cargo.toml
python3 -B research/work-items/RE-002-node115-token-text-pair-content/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
