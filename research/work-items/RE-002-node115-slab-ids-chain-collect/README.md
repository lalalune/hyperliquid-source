# RE-002 #11390: order-id chain collect into Vec<u64> (2 copies)

Node #115, artifacts/node/115/hl-node, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component orderbook, dependency rust-alloc (the std `Vec` collector instantiated for an orderbook iterator).
Static analysis and own rustc 1.95.0 builds only.

## Result

Two complete `.eh_frame` functions of shape 7f16454282 equal one compiled function outside their 11 relocation
fields; 1,872 of 1,948 bytes are raw-equal (census.json). Every relocation field reaches the callee the compiled
function names (census.py CHECKS; relocation symbols at the end of offline.log). Both copies have the same callees.

| Node 115 extent | Bytes | Caller (BTreeSet<u64>::from_iter) |
| --- | ---: | --- |
| 0x5b712f0..0x5b716be | 974 | 0x53483d0 |
| 0x5ba2d60..0x5ba312e | 974 | 0x5346040 |

The callers are registered in RE-001-i3917-bridge-selection-sets (five order-id sets, orderbook), where the
152-byte source iterator was not recovered. This packet recovers it.

## Observations

- The 152-byte iterator is a std `Chain`. Front half (0x50 bytes, `None` = tag 2 at +0): a B-tree `Iter` over
  `usize` keys (out-of-line `next` 0x51343f0) plus a reference to a vector of 0x110-byte entries at +0x48.
  Each key is bounds-checked against the vector length (+0x10), entries whose dword tag is 2 are skipped, and
  the `u64` at entry +0xf0 is yielded.
- Back half (+0x50, 72 bytes): tag 3 = `None`, tag 2 = a `VecDeque` iterator over 0xe0-byte rows (two slices,
  size hint = bytes / 224), otherwise a B-tree `Iter` (out-of-line `next` 0x513dd30, length at +0x90). The
  first word of each yielded row is the `u64` key.
- Capacity is max(4, back-half hint + 1) words; growth goes through `do_reserve_and_handle` 0x5963a10.

## Source

`app/src/main.rs`: `set.iter().filter_map(|&i| slab.get(i)).map(|o| o.oid).chain(map.keys().copied())` collected
into `BTreeSet<u64>` by two identical functions. `ext/src/lib.rs` is the L1Map of RE-002-node115-l1map-row208-collect,
with one change: `L1MapIter` declares `Small` before `Large`. With `Large` first the code tests the `None` tag
before the `Small` tag: same length, but 315 bytes differ from bodies.bin outside the relocation fields (controls.sh).

## Inferences and unknowns

- The entry vector with tag-2 vacant entries reads as a `slab::Slab` (`Entry::Vacant(usize)` / `Occupied(T)`);
  the probe defines its own `Slab` with that layout. That it is the `slab` crate is an inference.
- `Order` (0x110 bytes, dword tag at +0, oid at +0xf0) and the 216-byte map value are layout models; real
  field and type names are not recovered.
- Two instances are needed: with one collect function there is no out-of-line `Vec` collect (it is inlined
  into `BTreeSet::from_iter`); calling the two collects directly from `main` instead of taking their addresses
  gives 1,481-byte collects (controls.sh, offline.log). The node has two callers, so two instances fit the binary.

## Reproduce

    research/work-items/RE-002-node115-slab-ids-chain-collect/build.sh $TMPDIR/cb
    python3 research/work-items/RE-002-node115-slab-ids-chain-collect/census.py --write $TMPDIR/cb/a $TMPDIR/cb/b
    python3 research/work-items/RE-002-node115-slab-ids-chain-collect/census.py
    research/work-items/RE-002-node115-slab-ids-chain-collect/sweep.sh $TMPDIR/csw 1 2 4 5 8 16

    research/work-items/RE-002-node115-slab-ids-chain-collect/controls.sh $TMPDIR/cc

Only 8 codegen units give the body (1, 2 and 5: no out-of-line collect; 4: 2,181 bytes; 16: 1,481 bytes; offline.log).
