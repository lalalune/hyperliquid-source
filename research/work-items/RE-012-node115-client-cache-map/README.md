# RE-012: What code runs under node #115's client block cache?

- Component: `foundation` (map and library code), reached from `node-runtime`, issue #3927
- Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Claim status: observation; relocation-qualified, not raw-equal
- Addresses are ELF VAs. Static analysis and compilation only; the captured
  binary is never executed and the probe is never run.

## Answer

The cache update `0x5a5d5a0` (node/src/gossip_rpc.rs) is the only caller of three methods of
`L1Map<u64, (Arc<_>, Arc<_>)>`. All three match, with the 13 open library functions below them:

| Function | Address | Bytes |
| --- | --- | ---: |
| `L1Map::clear` | `0x4dc0950` | 368 |
| `L1Map::insert` | `0x4ddb720` | 1,327 |
| `L1Map::pop_first` | `0x4de4340` | 529 |
| `BTreeMap::pop_first` | `0x51d9c50` | 429 |
| `VacantEntry::insert_entry` | `0x51f1550` | 367 |
| `BTreeMap::from_iter` | `0x516cc90` | 466 |
| `bulk_push` | `0x4ccefd0` | 1,412 |
| `DedupSortedIter::next` | `0x4d5e050` | 337 |
| `Vec::from_iter` of the tree | `0x5b82ba0` | 507 |
| Drops: tree iterator, its guard | `0x5250480`, `0x51bd520` | 209, 190 |
| Drops: row slice, `Vec` elements | `0x57d76b0`, `0x5b4c3c0` | 180, 180 |
| Drops: `DedupSortedIter`, its peeked row, its `Vec` iterator | `0x4c2ede0`, `0x4c2b3e0`, `0x59d22d0` | 144, 115, 272 |

The first three are first-party (2,224 bytes); the other 4,808 bytes are core and alloc
code. Each is the only function in the target with that code.

## `insert` with a value that needs a drop

[RE-001-node115-alt-l1map-insert](../RE-001-node115-alt-l1map-insert/) matched 43 inserts and
left values that need a drop open. Its form (one shared bounds check, an early return in
`insert_entry`) also gives this one with two changes:

- an occupied entry takes the new value by value: `entry.insert(value)`;
- the closure around the entry is not needed.

With `mem::replace(entry.into_mut(), value)` in place, the target's copy of the value and its
landing pad are missing. Other open inserts of droppable values are worth retrying this way.

`pop_first` agrees with
[RE-009-node115-abci-history-pop-first](../RE-009-node115-abci-history-pop-first/).

## How the functions are found

`rebuild.py` follows calls from the three methods, in the compiler output and in the target.
168 fields are resolved. The 16 other probe functions they call are compared in full at the
address the target calls. Panic Locations in the standard library have the same line and column.

Five callees are bound by address only: the two `Arc` releases (`0x5a8d7c0`, `0x5a8b3e0`),
because the item types are stand-ins, and `0x4deb220`, `0x5b99c80` and `0x4f43e70`, which the
probe does not reproduce.

## Limits

- The cache update itself is **not** matched. The closest probe has its 944 bytes, but two
  adjacent `lea` instructions come in the other order. Match arm order, variant order and
  accessors in another crate did not change that.
- Names, the item types and the second user of the map are stand-ins. Unwind tables are not
  compared. No gate changes.

## Reproduce

Every dependency is a copy vendored in this repository, so an empty Cargo home works. The
functions are the same with 5, 6 and 7 codegen units.

```sh
./build.sh OUT && python3 rebuild.py --objects OUT --check
```

Each of the 6,360 compared code bytes is changed in turn and rejected. The test also moves
every operand.
