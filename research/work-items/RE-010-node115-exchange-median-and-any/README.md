# RE-010 node #115: scans of a user's reserve rows and the price median (three functions)

- Component: exchange, risk; dependencies: none. Issues: #3919, #3916, #3929.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `97e772d72c`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 3 complete functions of the node (1,207 bytes, 1,173 equal without masking) equal functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x3693030` | 432 | main | `node115_exchange_median_and_any::reserves::any_first` |
| `0x36943f0` | 435 | main | `node115_exchange_median_and_any::reserves::any_open` |
| `0x452aec0` | 340 | main | `l1::median::median` |

Builds: `main` is `harness/Cargo.toml`, 7 units.

## What the functions do

* `0x36943f0`, `any_open`: whether any row of a map has a nonzero word 1 or word 3. The map is the ring-or-tree map with a `u64` key and four-word values (rows of 40 bytes in the ring, tree nodes with values at `+0`). Three callers through a GOT slot (`0x2c767d0`, `0x560dd90`, `0x560eb10`).
* `0x3693030`, `any_first`: the same with word 1 alone. Nine references, among them the begin-block functions `0x2bdf8f0`, `0x54a9c70` and `0x54b66b0`.
* `0x452aec0`, `median`: a stable sort of a copy, 0 for no values, the middle value for an odd count and the overflow-free floor of the mean of the two middle values for an even count. The source is the one of [RE-007-i3916-risk-median-rebuild](../RE-007-i3916-risk-median-rebuild/), which had found the equal body but could not register it because of the size limit of the registry index at that time.

What the words of a row mean is not shown by these functions; the names in the harness are descriptive.

## Harness and build devices

* `harness/src/l1_map.rs` holds the part of the map model `src/node115-base/src/l1_map.rs` that is used here: the iterator is an enum of `vec_deque::Iter` and `btree_map::Iter`, and the scans are `values().any(..)`.
* The node calls the tree iterator's `next` (`0x37c9030`) out of line and joins the two iterator forms in registers before the loop. That depends on the codegen units. `harness/src/users.rs` therefore has two more users of the iterators and two fillers, `reserves::weight` is a third filler, and the program is built with 7 units. This set was found with `hlm search` and says nothing about the node's own calls.
* The median lives in the library crate `harness/l1`: the node reaches the sort through a GOT slot, and in the main crate the call would be direct.
* `0x3693030` is attributed to exchange because of its callers; the owner table lists it as unknown.
* `0x452aec0` has component risk, like the packet and the crate (`src/node115-risk-median` in `research/components.json`) from which the source comes. Three of its callers are registered as orderbook, `0x38b97a0` is the risk oracle price computation. An earlier version of this packet had it as exchange, which rested only on a lead in the owner table.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 7 referenced symbols: 3 equal body; 2 not compiled by this harness; 1 static or table; 1 import. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- The names are those of the harness, not of the node.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-010-node115-exchange-median-and-any/harness/Cargo.toml
python3 -B research/work-items/RE-010-node115-exchange-median-and-any/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
