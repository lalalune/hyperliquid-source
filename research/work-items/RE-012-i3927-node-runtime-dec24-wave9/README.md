# RE-012 #3927, dec24 wave 9: L1Map::remove, its demotion collect, and a bounded history of address sets (3 FDEs, 1,756 B)

- Target: Linux x86-64 hl-node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- No gate changes. The captured binary is parsed, never run.
- Result: every byte outside the relocation fields is equal over the complete `.eh_frame` FDE at each address.

| Key | #115 start | Bytes | Attribution | Compiled function |
| --- | --- | ---: | --- | --- |
| `remove` | `0x4ddc860` | 640 | foundation, first-party | `L1Map::remove`, u64 key, 168-byte value |
| `to_ring` | `0x5b92c40` | 680 | foundation, `rust-alloc` | `Vec::from_iter` over the tree's rows |
| `note` | `0x2754e50` | 436 | node-runtime, first-party | insert a copy of a set, then drop the first sets above a limit |

## Relation to earlier work

`RE-001-node115-client-map-removal` reproduced the bodies of `remove` and `to_ring` and identified the callers, both
gossip functions (`0x5a63100`, `0x5a6e1e0`). It needed an LLVM inline threshold of 225, which is not the default, and
registered nothing. Here both follow from the normal profile (opt-level 3, thin LTO) with five codegen units and
`remove` as the only map operation in the crate. The value is the record of wave 5 (`0x4df68c0`).

## Observed

- `remove` on a tree checks the size after every removal, also when the key was absent. Below 32 rows it collects the
  tree into a ring. On a ring a missing key returns at once.
- `note` works on a record with the map at +0, a B-tree set of 20-byte keys at +0x30 and a limit at +0x48. It copies the
  set, inserts it under the given u64 key, frees a replaced set, and calls `pop_first` while the map has more rows than
  the limit. Rows leave in key order.
- `note` has two callers, `0x2adce40` and `0x2cc1120`, both node-runtime by inventory.

## Inferred, not established

- The names `Seen` and `note` are ours, as is reading the key as a time. 16 bytes at +0x20 are not touched here.
- Neither first-party body carries a source location. `remove` is the method already reconstructed in
  `src/node115-base/src/l1_map.rs`; other instances are registered as first-party. `note` is not a library function and
  has only node-runtime callers.
- Unit counts are build conditions. Two units are used for `note`. A second user of the set iterator is needed, so that
  the iterator step stays out of line; `list` in the harness provides it.
- #115 has two copies of the value's drop glue: `remove` calls `0x4df68c0` and `to_ring` calls `0x51c3c40`. The harness
  has one. This is why referents are checked per window, not across windows.

## Checks

`verify.py` checks the target digest, that each window is one complete FDE, equality outside relocation fields, that
each direct call lands on an FDE start or in the PLT, that referents and destinations correspond one to one within a
window, and the address of `_rjem_sdallocx` and `_Unwind_Resume`. `--rebuild` makes two offline builds of each
configuration, each with an empty `CARGO_HOME`, and requires the committed bodies. It also compares the unwind records;
the verdicts are in [offline.log](offline.log). `--self-test` rejects one flipped bit at every byte outside the
relocation fields plus six structural corruptions per window.

`bodies.bin` keeps relocation fields zero. Their destinations in `records.json` are decoded from #115 operands, so
they are observations, not output of the build. The harness has no dependency outside this packet.

    python3 research/work-items/RE-012-i3927-node-runtime-dec24-wave9/verify.py --rebuild --self-test
    python3 -m unittest tests.test_node_runtime_i3927_dec24_wave9_115
