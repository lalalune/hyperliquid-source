# Sum of the genesis balances of a token (0x3bf9d10)

- Component: risk; dependencies: none. Issues: #3916.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `c5a664dec7`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 1 complete function of the node (1,017 bytes, 1,006 equal without masking) equals functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x3bf9d10` | 1,017 | main-u3 | `<genesis_total::Spot>::genesis_total` |

Builds: `main-u3` is `harness/Cargo.toml`, 3 units.

One function of the risk module, 1,017 bytes. Its callers are 0x3bf5120 (spot genesis, call at 0x3bf545a) and 0x2a918f0 (call at 0x2a92014); both are still open.

Observed in the bytes: the token is looked up in a map of the state at +0x4f0 (ring rows of 0x60 bytes, tree values of 0x58 bytes). A token without a row gives (1, 0). Otherwise the
u64 amounts of two maps of the row are added, the one at +0 with 20-byte keys and the one at +0x20 with 8-byte keys; the result is (1, sum), or (0, _) when an addition overflows.
The last 0x18 bytes of the row are not read here. Inferred: all names, `Option<u64>` as the result type, and that the keys are user addresses and token numbers.

What the match shows about the map: its iterator is built as a value first and moved into the loop afterwards. In the node the ring form and the tree form meet in one block that stores
all nine words of the iterator. With `iter()` returning the two-variant iterator directly, each form is stored on its own (1,049 bytes, similarity 0.649). With one more adapter on top
(`iter()` returns `impl Iterator`, a `Map` over the two-variant iterator) rustc no longer inlines `iter()` in MIR, LLVM does it later, and the body is equal. The adapter's closure
leaves no instruction, so its exact content is not known.

Build devices: 3 codegen units; `genesis_total` is `#[inline(never)]` and taken by address; `L1Map::keep` takes the address of the ring search, so that the key stays an argument by
reference; `rows` is a second user of both iterators, which keeps `btree_map::Iter::next` out of line; stand-in types for the state and the row reproduce sizes and offsets only.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 3 referenced symbols: 3 different body. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `genesis_total::l1_map::find::<u64, genesis_total::Genesis>` | `0x4555b00` | alloc collection VecDeque::binary_search_by emitted for L1 map (RE-001-node115-foundation-map-search) | different body: 313 bytes built, 311 in the node |
| `<alloc::collections::btree::map::Iter<[u8; 20], u64> as core::iter::traits::iterator::Iter` | `0x37c4430` | rustc 1.95.0 <alloc::collections::btree::map::Iter<K,V> as core::iter::traits::i (RE-002-node115-wave20-mono-link) | different body: 500 bytes built, 532 in the node |
| `<alloc::collections::btree::map::Iter<u64, u64> as core::iter::traits::iterator::Iterator>` | `0x37c3750` | rustc 1.95.0 <alloc::collections::btree::map::Iter<K,V> as core::iter::traits::i (RE-002-node115-wave20-mono-link) | different body: 496 bytes built, 528 in the node |

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- The names are those of the harness, not of the node.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-007-node115-genesis-total/harness/Cargo.toml
python3 -B research/work-items/RE-007-node115-genesis-total/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
