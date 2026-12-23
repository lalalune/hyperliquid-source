# RE-009 · #11359 · Nested map values in VTG

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Dispatch and layouts

P index 0x4b sends 32 bytes to 0x472e500. The comparison with 2^63
puts both ordinary ring capacities and the tree tag in case 2. Higher
words index the six targets at 0x7d98f4. The selected case goes to
child 4. Children 0, 1, 2 and 3 carry an address, a byte, the map and
another byte respectively. Cases 3 and 4 have no payload. The replay
uses physical map headers for case 2 and the explicit tags for the
other five. It makes no claim that a reserved word is a valid capacity.

P index 0x59 sends a 48-byte record, a string-keyed map and a two-way
ordinal-keyed map to three children. The standalone record and both
maps' values share visitor 0x46716c0. It passes items at relative
offsets 42, 0, 16, 40 and 41 to 0x41ad070. Both trees put their 48-byte
values before the parent and the keys. The table gives ring layouts.

| Visitor | Tree iterator | Stride | Value offset | Key width |
| --- | --- | --- | --- | --- |
| 0x3c4e4b0 | 0x37c4430 | 32 | 24 | 20 |
| 0x3c61ff0 | 0x37cc510 | 72 | 24 | 24 |
| 0x3c5eb70 | 0x37c96c0 | 56 | 8 | 1 |

## Offline reproduction

With the pinned artifact and existing VTG interpreter dependencies
available, run these commands from the repository root.

```sh
python3 -B research/work-items/RE-009-node115-vtg-nested-maps/replay.py
cargo +1.95.0 test --offline --locked --manifest-path src/node115-abci/Cargo.toml
cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml
```

The interpreter reads the ELF as data. Separate pointer probes measure
720 ring handoffs and 12 tree traversals. The full writer replay records
42 bodies, 27 single images and two accumulated streams. It checks equal
encodings for both physical representations of each map, including all
four mixtures in the two-map record. This replay needs over 32 writer
buffers of 32 KiB each. The packet's allocator hook uses the unused
tree-scratch portion of its own interpreter heap and checks the bounds
of both allocations and inputs. The shared interpreter is unchanged.

Rust compares encodings and digests in record and key positions and
rejects invalid tags, duplicate keys and missing allocations. The prior
reader failed the new positive case. See `offline.log`. Four P indices
remain unresolved at this revision. This does not establish the full
checkpoint or any module acceptance gate.
