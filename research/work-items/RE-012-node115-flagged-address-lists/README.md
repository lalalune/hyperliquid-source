# Address list of flagged map rows (0x5b91e90) and the program's main future (0x2cd8370)

- Component: foundation, node-runtime; dependencies: rust-alloc. Issues: #3927 #11390.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `b87b5a56c9`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 2 complete functions of the node (837 bytes, 809 equal without masking) equal functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x2cd8370` | 63 | main | `program main: pass the async main body to the runtime (0x2cd8370)` |
| `0x5b91e90` | 774 | main | `Vec<Ipv4Addr>::from_iter: keys of the flagged rows (32-byte values) of a small-or-large map (0x5b91e90)` |

Builds: `main` is `harness/Cargo.toml`, 16 units, flags `['--cfg=f0', '--cfg=f1']`.

**`0x5b91e90` (774 bytes)** is `Vec::<Ipv4Addr>::from_iter`, called only by the matched `BTreeSet<Ipv4Addr>::from_iter` `0x5349480`. Observed: the iterator walks a map that
is either a ring of 40-byte rows (tag 2) or a B-tree (step function `0x513d8d0`), keeps the rows whose byte at value `+0x18` is not zero and copies the four-byte key.
It differs from `0x5acbae0` (packet RE-012-i3927-node-runtime-dec24-wave14, whose source this harness adapts) only in the value size: 32 bytes here, 16 there.
The contents of the first 24 value bytes are not known (`at: [u64; 3]` is a stand-in), and so are all names.

**`0x2cd8370` (63 bytes)** is passed by `main` (`0x2cef8f0`) as a function pointer. Observed: it reserves 0x2c48 bytes, sets one byte at `+0x21a` of a buffer to zero and passes the buffer
to `0x2ae1690`, which refers to the Tokio runtime context and the thread parker. Inferred: this is the program's `main` with an async body that is not started yet: a future of up to 0x2c40 bytes whose state byte
is at `+0x21a`, passed to a runtime's `block_on`. `harness/src/entry.rs` has an async block of that size; the locals and the two awaited parts are stand-ins, chosen only for size and state offset. The body of `0x2ae1690`
is not rebuilt.

**Build devices.** 16 codegen units with two filler functions (`--cfg=f0`: 1,200 `black_box` statements in the crate root, `--cfg=f1`: 2,000 in a module of their own); without them the B-tree step is
inlined into `from_iter`. `users.rs` has further loops over the same B-trees. The allocator is a shim with the call shape of tikv-jemallocator.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 7 referenced symbols: 3 equal body; 2 not compiled by this harness; 1 different body; 1 static or table. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `node115_flagged_address_lists::entry::block_on::<node115_flagged_address_lists::entry::bod` | `0x2ae1690` | nothing | different body: 705 bytes built, 4386 in the node |

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- That a library function is equal does not show which first-party code calls it.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-012-node115-flagged-address-lists/harness/Cargo.toml
python3 -B research/work-items/RE-012-node115-flagged-address-lists/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
