# RE-002 node #115: B-tree insertion for four key/value layouts, one bulk push, one removal, and two Vec drops

Issue #11390 (rust-alloc part p04). Node #115 only, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

**Result.** The probe crate of [RE-002-node115-btree-owned-values](../RE-002-node115-btree-owned-values/README.md), with four
more insertion layouts, compiled with Rust 1.95.0, emits 10 functions that equal 12 complete `.eh_frame` FDEs (25,624 bytes).
Every byte outside a relocation field and every exception table is equal, referenced constants are equal, and each of the
474 relocation fields resolves consistently (one source symbol, one destination). All twelve are code of Rust `alloc` library
(`dependency: rust-alloc`). No first-party credit and no gate.

| Window | Bytes | Function |
| --- | ---: | --- |
| `0x4c47d10`, `0x4c741e0` | 3,711 each | `Handle::insert_recursing`, instantiated by `VacantEntry::insert_entry` |
| `0x51f16c0`, `0x51f1d30` | 395 each | `VacantEntry::insert_entry` (callers of the two above) |
| `0x4c82320` | 3,758 | `Handle::insert_recursing`, 8-byte key, same 0x260-byte value |
| `0x51ef6f0` | 395 | `VacantEntry::insert_entry` (caller of `0x4c82320`) |
| `0x4c552b0` | 4,157 | `Handle::insert_recursing`, 20-byte key, 0xb0-byte value |
| `0x4c3d600` | 3,569 | `Handle::insert_recursing`, 20-byte key, 16-byte value holding a tokio `Sender` |
| `0x4cc44d0` | 1,482 | `NodeRef::bulk_push` for the same row |
| `0x4d2ca30` | 3,177 | `Handle::remove_leaf_kv` (the `ExtractIf` closure of `retain`) for the same row |
| `0x5b4cbe0` | 429 | `<Vec<T> as Drop>::drop`, row `Two<Option<u64>, OutOfLine<42>>` |
| `0x5b4ea10` | 445 | `<Vec<T> as Drop>::drop`, row `Two<Option<u64>, OutOfLine<39>>` |

The two Vec drops come from layouts that the owned-values packet already compiles; that packet only scans insertion and
bulk-push functions, so they were never compared. Both builds of the probe (`default` and `limit70`) give all twelve; the
default release profile alone is enough (`--compare-builds` output in `offline.log`).

## Observations

- `0x4c47d10` reads the leaf length at `+0x1a2a`, stores the key byte at `+0x1a2c+idx`, moves values with stride
  `0x260` (608) and allocates `0x1a38`-byte leaves; the edge array of internal nodes starts at `0x1a38`. The key arrives
  in `edx` and is stored as one byte.
- The split result uses value 2 in the first value word as its empty case, so the value starts with a field that has a
  two-value niche (stand-in: `Option<u64>`).
- Cleanup paths call a separate value destructor (`0x4c331e0` in one copy, `0x51c4410` in the caller) instead of inlining it.
- The only direct callers are `0x51f16c0` and `0x51f1d30`, which are themselves only called from `0x4da64e0` and `0x4da7e20`.

## How the layout was found (negative results in `offline.log`)

The value stand-in `Two<Option<u64>, OutOfLine<74>>` gives a 3,739-byte body: same instructions apart from register
choice, spill-slot order and edge addressing, but the value destructor is inlined into the cleanup paths. A value whose own
drop glue calls four out-of-line destructors, `Five<Option<u64>, OutOfLine<20>, OutOfLine<20>, OutOfLine<20>,
OutOfLine<14>>`, keeps `drop_in_place` out of line as the node does and gives the equal 3,711-byte body.
`Three<Option<u64>, String, OutOfLine<71>>` (3,693 B) and `Four<Option<u64>, Vec<u64>, String, Words<68>>`
(3,647 B) differ.

## The two other insertion layouts

- `0x4c82320` has the same value stride with the length at `+0x1a82`: 8-byte keys at `+0x1a28`. Stand-in key `u64`,
  same value stand-in as above.
- `0x4c552b0` moves 0xb0-byte values, keeps the length at `+0x876` with 20-byte keys at `+0x798`, and uses
  `0x8000000000000000` in the first value word as the empty split result (a capacity niche). Stand-in value
  `Five<Vec<u64>, OutOfLine<5>, OutOfLine<5>, OutOfLine<5>, OutOfLine<4>>`; the node calls destructor `0x4c321d0`.
  Its caller `0x51f2020` (430 B) is equal too but already registered by RE-001-node115-upper-l1map-row-drops; not claimed here.

## The sender row (`0x4c3d600`, `0x4cc44d0`)

A 20-byte key and a 16-byte value whose separate destructor (`0x4c34020`, 181 B) decrements a sender count at `+0x1f0`
of the shared block, calls `tokio::sync::mpsc::list::Tx::close` (`0x581b8c0`), wakes the receiver and drops the `Arc`: the
drop of a tokio bounded `Sender`. The probe uses the vendored tokio 1.53.1 (`src/net-utils/vendor`) with value
`Two<tokio::sync::mpsc::Sender<u64>, [u32; 2]>`. Three things were needed (the scalar-pair control is in `offline.log`):
- a value that is not a scalar pair, so it is passed by reference as in the node (`Two<Sender<u64>, u64>` gives 3,593 B and a
  405-byte `insert_entry`);
- extra callers through the entry API and `BTreeMap::retain` (`entries()` in `src/lib.rs`); without them the insertion is
  inlined into `L1Map::insert`;
- plain stand-ins (`Two<Ptr, Ptr>`) reach only 78% of mnemonics.
The removal body `0x4d2ca30` (`remove_leaf_kv`, 3,177 B) pops an emptied root inside its closure, as `BTreeMap::retain`
(through `ExtractIf`) does; with a `BTreeMap::remove` caller instead it is 3,065 B (`OccupiedEntry::remove_kv` only sets a
flag). The insertion caller `0x51f0490` and `remove_kv_tracking` `0x4d37710` are already registered by other packets.

## Unknowns

- Types are layout stand-ins chosen until the code was equal. A match fixes the key size, the value size, the niche and that
  the value drop is a separate function; not the types or their names. Neighbouring labels call the destructor
  `drop_in_place<guardenv::Observer>`; that is not checked here.
- Equal library code does not identify its caller; the owner of the map is not established.

## Other functions this build equals (not registered here)

With `--discover` the build also equals nine free FDEs on other part lists: `0x26d7800` (`insert_entry`, 513 B,
rust-alloc-p03) and six `<Vec<T> as Drop>::drop` bodies of 426 bytes: `0x2826430`, `0x3d653a0`, `0x59cfcf0`
(rust-alloc-p03) and `0x2826870`, `0x3d63250`, `0x59d5460` (foundation-p05), and two 194-byte `Vec::drop` bodies `0x59d0070`, `0x59d23e0` (rust-alloc-p05). `records.json` keeps the windows on this part list; the discovery output is in `offline.log`.

## Reproduction

```sh
python3 -B research/work-items/RE-002-node115-alloc-p04-btree-values/rebuild.py --build "$TMPDIR/p04-btree-values"
python3 -B research/work-items/RE-002-node115-alloc-p04-btree-values/rebuild.py --compare-builds "$TMPDIR/p04-btree-values"
python3 -B research/work-items/RE-002-node115-alloc-p04-btree-values/rebuild.py
python3 -B -m unittest tests.test_node115_alloc_p04_btree_values
```

The first command compiles both builds and fails if a stored body changes. The third needs no compiler. Crates come from
the vendored copies the owned-values packet uses. Nothing is executed. The probe source is MIT.
