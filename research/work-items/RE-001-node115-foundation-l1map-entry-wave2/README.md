# RE-001 node #115 foundation: `base/src/l1_map/entry.rs` entry wave 2

Issue #3906, component `foundation`. Target: Linux x86-64 node #115 (`artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).

This packet matches two previously unregistered `.eh_frame` `.text` FDEs. Both reference a
`core::panic::Location` for `base/src/l1_map/entry.rs:64:17` and the string "Out of bounds access".
One `rustc +1.95.0` object build of [crate/src/lib.rs](crate/src/lib.rs) reproduces both. All
non-relocation bytes are equal, and every relocation field resolves to a pinned target destination.

| Start | End | Size | Function | Relocations |
| --- | --- | ---: | --- | ---: |
| `0x2423f70` | `0x24240af` | 319 B | `Entry::or_default<K20, u64>` | 5 |
| `0x3f189f0` | `0x3f18b93` | 419 B | `Entry::or_insert_with<K16E2, V56, F>` | 6 |

Total: 738 B; 694 / 694 non-relocation bytes equal; 11 relocation fields.

## Observations (from [offline.log](offline.log))

- `0x2423f70` calls the B-tree vacant insertion at `0x26d7bc0` and the `VecDeque` insertion at
  `0x24be490`. It panics through the `expect_failed` GOT slot `0x64df770`, which holds `0x1680bd0`.
- `0x3f189f0` calls `0x36738e0` (the default constructor, `bucket_guard::window::BucketWindow::new`), the `VecDeque` insertion at `0x454bf20`
  and the B-tree vacant insertion at `0x3709690`. It uses the same GOT slot.
- Each call destination is the start of a target FDE.
- Changing any single bit of any non-relocation source byte breaks equality (2,392 and 3,160 mutations).

## Inferences

- At `0x2423f70`, the entry tag is a `u16` at offset 0. The value 2 selects `Occupied`, and bit 0
  selects the B-tree vacant path. The small key copy is 20 bytes from offset 2. This layout follows from
  a 20-byte, 2-aligned key whose niche sits at its first field. The carrier `K20(E16 repr(u16), [u16; 9])`
  makes rustc keep a tagged `VacantEntry`. The value is 8 bytes and the default writes 0.
- At `0x3f189f0`, the key is wave 1 `K16E2` (an enum byte followed by 15 bytes). The value is 56 bytes.
  The default comes from an out-of-line call with the constant 3 and one captured reference.
- The `*_oi` and `*_vi` callers of the same key and value types keep the collection insertions out of
  line, as in the target. Without them, rustc inlines the B-tree insertion.

## Unknowns

- The real key and value types. `0x36738e0` is already identified as `bucket_guard::window::BucketWindow::new` by
  [RE-001-node115-bucket-window-identity](../RE-001-node115-bucket-window-identity/README.md): its offline.log gives
  the only direct call site as `0x3f18a4e`, inside `0x3f189f0`, after `mov esi, 3`, matching the constant 3 here.
  `mk` remains a layout stand-in for that call; the probe does not link the real constructor.
- The callers of both functions and the callee bodies. Their registration status is not changed here.

## Verification

```bash
python3 research/work-items/RE-001-node115-foundation-l1map-entry-wave2/replay.py
cargo +1.95.0 test --manifest-path research/work-items/RE-001-node115-foundation-l1map-entry-wave2/crate/Cargo.toml --offline --locked
python3 -m unittest tests/test_node115_foundation_l1map_entry_wave2.py
```

`replay.py --write` regenerates `bodies.bin` and `windows.json`. Without `--write` it checks them.
The script statically reads the pinned node and never executes it. New code is MIT.
