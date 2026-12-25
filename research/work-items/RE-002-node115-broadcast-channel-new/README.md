# Constructor of a Tokio broadcast channel, at 0x5964590

- Component: foundation; dependencies: vendored-crates. Issues: #11389 #11390.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `367cdf6228`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 1 complete function of the node (377 bytes, 333 equal without masking) equals functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x5964590` | 377 | main | `tokio::sync::broadcast::channel` |

Builds: `main` is `harness/Cargo.toml`, 1 units.

The function is `tokio::sync::broadcast::channel` of tokio 1.53.1 for an event of 24 bytes.

Observed in the node code

* Arguments: result slot, capacity and the caller's location. Capacity 0 and capacities with the top bit set panic with the two texts of Tokio.
* The capacity is rounded up to a power of two. The slot buffer comes from 0x4e00a30 (48-byte slots) and is released by 0x594de60 in both landing pads.
* The shared part is one block of 0x88 bytes: strong and weak count, buffer pointer and length, capacity minus one at +0x20, and two counters that start at 1, at +0x38 and +0x58.
* `handle_alloc_error` stands before the two capacity panics.

What decided the match: the order of these cold blocks. With the usual build the test for a failed allocation has a branch weight of 1 to 2,000, like the two assertions, and its block comes after them. A `Box::new(())` in the same codegen unit moves the block to the front, presumably because the weight is then missing (the weights of that second build were not printed). So the unit of the node probably also builds a box of size zero. This is an inference from the block order.

Build devices, no claim about the node: the channel is made in a library crate with 3 codegen units under a thin driver. A second caller keeps the constructor a function. `EmptyBox` puts the empty box into the unit of `tokio::sync::broadcast`. `Event` is a stand-in with the size, niche and unwinding destructor of the real event.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 8 referenced symbols: 4 equal body; 2 different body; 1 static or table; 1 not compiled by this harness. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `core::ptr::drop_in_place<alloc::boxed::Box<[tokio::loom::std::parking_lot::Mutex<tokio::sy` | `0x594de60` | core (rustc 1.95.0) drop glue of the tokio broadcast slot buffer Box<[Mutex<Slot (RE-010-i3924-broadcast-recv) | different body: 254 bytes built, 225 in the node |
| `alloc::boxed::iter::<impl core::iter::traits::collect::FromIterator<I> for alloc::boxed::B` | `0x4e00a30` | <Box<[Item48]> as FromIterator>::from_iter (RE-012-i3927-node-runtime-first-party-logic-wave14) | different body: 461 bytes built, 438 in the node |

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- That a library function is equal does not show which first-party code calls it.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-002-node115-broadcast-channel-new/harness/Cargo.toml
python3 -B research/work-items/RE-002-node115-broadcast-channel-new/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
