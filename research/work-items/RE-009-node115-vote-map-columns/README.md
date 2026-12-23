# RE-009 · #11359 · Slot 39 map columns

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The [validator vote reader](../RE-009-node115-validator-vote-key/README.md)
decoded nested keys but still lost slot 39 on nonempty tree-backed
votes, record groups, member pairs, balances or address sets. All five
visitors below feed the same three-column runner at 0x41adc70. Their
iterators have distinct node layouts.

| Visitor | Iterator | Ring stride, value offset | Parent | Key base, width | Value base, width | Length | Edges |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 0x3c54dc0 | 0x37cb3c0 | 304, 176 | 0xd10 | 0x580, 176 | 0, 128 | 0xd1a | 0xd20 |
| 0x3c5dc70 | 0x37cc960 | 40, 0 | 0 | 0x1c4, 0 | 8, 40 | 0x1c2 | 0x1c8 |
| 0x3c54280 | 0x37c7030 | 64, 0 | 0x2c0 | 0x2cc, 0 | 0, 64 | 0x2ca | 0x2d0 |
| 0x3c51d00 | 0x37c4430 | 32, 24 | 0 | 0x60, 20 | 8, 8 | 0x13e | 0x140 |
| 0x3c5f6b0 | 0x37c5980 | 20, 20 | 0 | 8, 20 | 0xe8, 0 | 0xe6 | 0xe8 |

The parent edge index is a halfword two bytes before length. Tree
visits retain in-order traversal. The decoder shares allocation claims
across the new tree paths, nested key collections, strings and vectors.
This is necessary to reject an address-set node that also claims another
set's allocation. Zero-sized group keys retain every value. Unit values
preserve a present stream with no bytes for nonempty address sets.

[replay.py](replay.py) interprets the visitor and iterator bytes using
the repository's offline x86 model, with synthetic storage and hooks at
allocation and aggregation boundaries. It checks actual key and value
pointers, method relocations and the count leaf for 660 rings and 15
trees per visitor. Controls independently perturb a key pointer, value
pointer and count for each visitor. [visitors.txt](visitors.txt) pins
the indexed function extents, raw hashes and descriptors. No captured
program is launched.

The Rust tests compare all 32 combinations of these five representations
against a populated synthetic ring root. They exercise a two-level tree,
truncation and omission of each allocation, child and parent corruption,
a cycle, count faults, duplicate addresses and shared ownership. The
previous decoder misses slot 39 on the two valid tree controls. See
[offline.log](offline.log). The checks establish traversal for the supplied
layout. They do not infer a comparator, provide real checkpoint inputs
or establish whole-root equivalence. Acceptance gates remain unchanged.

```sh
p=research/work-items/RE-009-node115-vote-map-columns
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/replay.py"
python3 -B research/work-items/RE-009-node115-validator-vote-key/check.py
cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml --test checkpoint_root --test checkpoint_vote_keys
cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml --no-fail-fast
```
