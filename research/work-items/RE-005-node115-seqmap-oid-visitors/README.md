# foundation: two readers of insertion-ordered maps with an order id as key

- Component: foundation; dependencies: none. Issues: #3906 #3907.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `e0e3f0f946`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 2 complete functions of the node (1,366 bytes, 1,228 equal without masking) equal functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x4ed9090` | 673 | main | `Order-id map reader over a byte sequence, order id to book key` |
| `0x4edcf20` | 693 | main | `Order-id map reader over a byte sequence, order id to client id` |

Builds: `main` is `harness/Cargo.toml`, units as in its profile.

## What the functions do

Both are `visit_seq` of the visitor that reads an insertion-ordered map from a sequence of pairs and rejects a repeated key, here over serde's `SeqDeserializer` of copied bytes. rmp-serde takes that path when a byte string stands where a sequence is expected. Every element is then a single byte, which is not a pair, so the reader ends with the error of `visit_u8` or with an empty map.

| Function | Map | Insert | Drop glue of the map |
| --- | --- | --- | --- |
| `0x4ed9090` | order id to the key of its order in the book | `0x4eeed90` | `0x4e4e6e0` |
| `0x4edcf20` | order id to a 16-byte client id | `0x4ef3170` | `0x4e4d6a0` |

Unlike their siblings with an address as key they do not read the thread-local random state: the hash of the order id needs no seed.

## What decided the match

RE-005-node115-seqmap-cautious-readers left both open, because its build hashes the key in the reader while the node hashes it inside `insert_full`. Two things together give the node's code:

- The limit for the preallocation has the form of serde's private helper, with the test for an element of size zero.
- Six codegen units for every crate of the harness. The visitor, `IndexMap::insert_full` and the reader of the pair then share a unit. The hash is part of `insert_full`, and the drop glue of the map stays a call: before linking it costs 345 for LLVM's inliner, whose limit is 250.

## Build devices

- The harness is the one of RE-008-alt-userdata-reader-p02 with the changed limit. Its other records are users of the shared readers.
- The unit count is a property of this harness, not a finding about the node.

## Limits

Equal code does not identify the key and value types. The names come from the harness; the value sizes (8 and 16 bytes) and the calls are what the node shows. The siblings `0x4ee1950`, `0x4ed87c0`, `0x4ee08d0` and `0x4ee2410` are still open.

## Ownership

The two functions are counted under foundation, like the other readers of the same two maps (`0x4edd1e0`, `0x4ee2150`), which have the same callers `0x4923c60` and `0x4c08c60`.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 16 referenced symbols: 7 equal body; 3 static or table; 3 different body; 2 same length; 1 not compiled by this harness. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `core::ptr::drop_in_place<indexmap::map::IndexMap<alt_state_decode::Oid,alt_state_decode::e` | `0x4e4d6a0` | core::ptr::drop_in_place<alt_trading_json_decode::exch::SeqMap<alt_trading_json_ (RE-001-i3906-foundation-relocations-wave5) | different body: 171 bytes built, 184 in the node |
| `core::ptr::drop_in_place<indexmap::map::IndexMap<alt_state_decode::Oid,alt_state_decode::b` | `0x4e4e6e0` | core::ptr::drop_in_place<indexmap::map::IndexMap<alt_trading_json_w2::exch::Perp (RE-010-alt-trading-state-json-trackers-and-value) | different body: 179 bytes built, 192 in the node |
| `core::ptr::drop_in_place<hashbrown::table::HashTable<usize>>` | `0x4e51280` | hashbrown (0.15.2) _ZN4core3ptr58drop_in_place$LT$hashbrown..raw..RawTable$LT$us (RE-002-node115-hashbrown-raw-link) | different body: 87 bytes built, 89 in the node |
| `indexmap::map::IndexMap<K,V,S>::insert_full` | `0x4ef3170` | indexmap 2.10.0 insert_full, Oid to Cloid model (RE-001-node115-l1-oid-pairs) | same length, 1 fixed bytes differ |
| `indexmap::map::IndexMap<K,V,S>::insert_full` | `0x4eeed90` | indexmap 2.10.0 insert_full, Oid to BookOrderKey model (RE-001-node115-l1-oid-pairs) | same length, 1 fixed bytes differ |

Panic locations in crates that the node builds from its own `z_vendor` copy (`serde_core/src/de/value.rs`) have the file, line and column of the published version used here.

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- The names are those of the harness, not of the node.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-005-node115-seqmap-oid-visitors/harness/Cargo.toml
python3 -B research/work-items/RE-005-node115-seqmap-oid-visitors/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
