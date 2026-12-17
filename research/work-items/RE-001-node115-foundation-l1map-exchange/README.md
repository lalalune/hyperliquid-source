# RE-001 node #115: read-then-write use of `L1Map::entry`

Issue #3906, component `foundation`. Node #115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

**Result.** One function rebuilt with Rust 1.95.0 reproduces 2 complete `.eh_frame` FDEs, `0x4dbe6b0` and `0x4dbe7e0`
(289 bytes each, 578 in total), that had no registered window. Every byte outside a relocation field is equal and
neither has an exception table. The bodies are relocation-qualified, not raw-equal: their 18 operand fields are
resolved but not placed.

## Observations

- The two bodies differ only in relocation fields. They call different copies of three functions.
- Each has two panic locations, `base/src/l1_map/entry.rs:60:13` and `:64:17`, both "Out of bounds access".
  `rebuild.py` requires the same file, line and column in the node. `&map[idx].1` on line 60 and `&mut map[idx].1` on
  line 64 of `src/l1_map/entry.rs` give them. No earlier foundation packet checks 60:13 together with 64:17.
- An occupied entry is read first (60:13). The store that follows has no check of its own.
- A missing key is inserted. Both cases return the previous value as an `Option` in two registers.

## Source form

The entry module is the one of `RE-001-node115-foundation-l1map-insert-inlined`, with `#[inline]` added to `get`,
`get_mut`, `into_mut` and `VacantEntry::insert`. In scratch runs:

- without the added attributes, the closest body was 279 or 295 bytes long instead of 289;
- with `OccupiedEntry::insert` instead of `*entry.get_mut() = value`, the size was right but the bytes were not;
- a free function in another module gave the same bytes as the method used here.

## Inferences and unknowns

- `exchange` is a name chosen here. Whether the node has a method, a free function or a closure is not known.
- `u64` is a stand-in for an 8-byte key and an 8-byte value. The owner of the maps is not known, so the component
  follows the panic locations, not a caller.
- `#[inline]` and `codegen-units = 256` are what this probe needs. They are not claims about the node's source.
- A scratch sweep of 520 key and value pairs found no further window for this form. It is not part of the replay.

This packet closes no gate.

## Reproduction

```sh
python3 -B research/work-items/RE-001-node115-foundation-l1map-exchange/rebuild.py --build "$(mktemp -d)"
python3 -B research/work-items/RE-001-node115-foundation-l1map-exchange/rebuild.py
python3 -B -m unittest tests.test_node115_foundation_l1map_exchange
```

The first command compiles the probe (all dependencies are vendored in this repository) and fails if the result
differs from the stored body. The second compares the stored body with the node. Neither runs the probe or the node.
The comparison rules are imported from `RE-001-node115-foundation-l1map-insert-calls`. [offline.log](offline.log)
holds the output of one build and one replay.
