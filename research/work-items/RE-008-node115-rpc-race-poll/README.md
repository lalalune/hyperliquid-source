# Poll of the consensus RPC race, SelectOk over boxed requests, at 0x5862980

- Component: foundation; dependencies: vendored-crates. Issues: #3926 #11389.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `5506de94ef`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 1 complete function of the node (858 bytes, 825 equal without masking) equals functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x5862980` | 858 | u3_r0_g0_v1 | `futures-util SelectOk::poll over the boxed consensus RPC requests (0x5862980)` |

Builds: `u3_r0_g0_v1` is `harness/Cargo.toml`, 1 units.

The function polls the race between the boxed consensus RPC requests: `futures_util::future::SelectOk<Pin<Box<F>>>`, source line select_ok.rs:59:37.

Observed in the node code

* The set is a `Vec` of 8-byte boxes. Each one is polled through 0x59f73d0, which gets the result slot, the address of the box and the context. Tag 0x2f of the result is Pending, 0x2e is success, and every lower value is an error.
* A finished request is removed from the vector (memmove, length minus one; the bounds check panics in `Vec::remove`) and dropped by 0x594bfe0, which releases a block of 0x2a00 bytes with its state byte at +0x29f8.
* Success returns the 24-byte value at +8 together with the remaining vector, which is replaced by an empty one. In a landing pad this value is dropped by 0x59572b0 as a `Vec` of 0x1b0-byte rows.
* An error is returned only when no request is left. Otherwise it is dropped in place: tag 0x10 owns two strings, tags 0x13 and 0x20 own one. That is the enum of 46 variants whose separate drop glue is 0x59539d0.

Inferred: the names `Request`, `Committed` and `QcError` with its variants. The request future is a stand-in. Only its size, its state byte and the presence of a large poll and a large destructor are modelled, not its behaviour.

Build devices (no claim about the node's source)

* Crate `race` has 3 codegen units, `types` is a separate crate, and the allocator is declared in the driver crate.
* `weight.rs` is filler. Destructors of 96 `Vec` element types give weight to the unit of `alloc::raw_vec`. One shared inline filler joins the units of `alloc::vec` and `select_ok`. With this split the destructor of `RawVec<u8>` is outside the unit of the poll, so the error glue is inlined only during ThinLTO, and the result stays in one stack slot as in the node.
* `select_ok`, the owning iterator and a check that returns the error are extra users of the destructors.
* The stand-in destructors can unwind (`panic!`), which gives the `panic_in_cleanup` pad.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 9 referenced symbols: 3 equal body; 3 different body; 1 static or table; 1 not compiled by this harness; 1 import. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `core::ptr::drop_in_place<alloc::vec::Vec<types::Committed>>` | `0x59572b0` | Consensus messages: drop Vec<Committed> (RE-008-i3926-consensus-relocations-wave4) | different body: 194 bytes built, 92 in the node |
| `core::ptr::drop_in_place<core::pin::Pin<alloc::boxed::Box<race::request::Request>>>` | `0x594bfe0` | Consensus RPC queue (boxed timeout cleanup) (RE-008-i3926-consensus-relocations-wave4) | different body: 394 bytes built, 259 in the node |
| `<core::pin::Pin<P> as core::future::future::Future>::poll` | `0x59f73d0` | nothing | different body: 492 bytes built, 9403 in the node |

Panic locations in crates that the node builds from its own `z_vendor` copy (`futures-util/src/future/select_ok.rs`) have the file, line and column of the published version used here.

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- That a library function is equal does not show which first-party code calls it.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-008-node115-rpc-race-poll/harness/Cargo.toml
python3 -B research/work-items/RE-008-node115-rpc-race-poll/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
