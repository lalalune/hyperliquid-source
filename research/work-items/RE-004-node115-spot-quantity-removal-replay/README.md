# RE-004: machine replay of #115 `0x2d2d020`, the side-two quantity removal, from its entry

- Component ID: RE-004 `assets` ([#3908](https://github.com/lalalune/hyperliquid-source/issues/3908)).
- Target release and full SHA-256: Linux x86-64 node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit: based on `fdcad19fa`. No reference source. Container names
  (`VecDeque`, `BTreeMap`, `remove`, `IntoIter`) are inferred from interpreted
  behaviour and node layouts; no code was copied.
- Claim status: observation for the FDE extents, anchors, call edges, slot
  relocations and every interpreted result. Role names (owner, account map,
  quantity store, first store) are inferences.
- Scope included:
  - `0x2d2d020` from its entry with the first store `0x2d2f510` stubbed. Every
    second-store map helper it reaches runs from its own bytes (table below), but
    nine of the helpers listed in `records.json` are not reached;
  - the signal route: `0x2d32af0` from its entry, as `0x2d30eb0` calls it at
    `0x2d31455`, with `0x2d2d020` and the error drop `0x2df6730` real, up to the
    converter call after an Ok removal or to its return after an error;
  - on the crate side, `SideTwoAccounts::remove_quantity`, which goes through
    `SideTwoStore::remove_quantity` and `remove_side_two`.
- Scope excluded:
  - the first-store removal `0x2d2f510`, stubbed: its result tag routes the call
    (2 goes on to the second store, anything else is returned as side one);
  - the converters `0x2a81550` and `0x2a80cb0` and the rest of `0x2d32af0` after them;
  - the converted route's own run: `0x2d301b0` calls `0x2d2d020` at `0x2d305ab`
    with (out, owner, account, key), which the event replay
    (`RE-004-node115-spot-quantity-event-replay`) checks with `0x2d2d020` stubbed.
    Here only its result handling is anchored;
  - allocation failure, panics and unwinding (the stubs halt), empty-root trees,
    duplicate or unsorted keys and every progress gate.

## Why

`remove_side_two`, `SideTwoStore::remove_quantity` and
`SideTwoAccounts::remove_quantity` were written from a static reading of
`0x2d2d020` (`RE-004-node115-spot-amount-batch-handoff/quantity-removal`) and
were not validated. That packet projected the ring shift by hand and did not
cover the tree, demotion or account-cleanup paths. This packet runs the native
bytes from the entry and compares the resulting maps.

## Reproduce

Run from the repository root on Linux x86-64 with the hydrated artifact. The
interpreter is `tools/x86_115.py`, which reads the ELF as data. Observed versions:
Python 3.12.3, rustc 1.95.0 and 1.94.1.

```sh
p=research/work-items/RE-004-node115-spot-quantity-removal-replay
c=src/node115-spot-scalar-conversions/Cargo.toml
python3 -B $p/verify.py --check   # without --check it rewrites records.json and the vectors
cargo +1.95.0 test --offline --locked --manifest-path $c --test removal_vectors
cargo +1.94.1 test --offline --locked --release --manifest-path $c --test removal_vectors
python3 -B $p/controls.py         # eight planted model errors must each fail the test
(cd $p && sha256sum -c MANIFEST.sha256)
```

`verify.py` takes about 30 s and is deterministic (seed 3908, 1,536 cases).
`offline.log` holds the observed output.

Before interpreting, it checks:

- the input digest and 38 exact FDE extents;
- 25 byte anchors and 20 direct-call destinations, including both route call sites
  (`0x2d32b38`, `0x2d305ab`) and the signal-route call `0x2d31455`;
- 7 RELATIVE slots (allocate `0x64df480`→`0x6355830`, free `0x64df4a0`→`0x635de30`,
  five panic entries) and the GLOB_DAT imports memcmp (`0x64dfb50`), memcpy
  (`0x64df508`) and memmove (`0x64df568`).

## Evidence

Interpreted from their own bytes (bytes reached / FDE size, from `records.json`):

| Function | Role (inferred) | Reached |
|---|---|---:|
| `0x2d2d020` | removal, from the entry | 2,170 / 2,361 |
| `0x2d32af0` | signal route, from the entry | 364 / 750 |
| `0x24c55a0` | account VecDeque binary search, 20-byte memcmp | 436 / 455 |
| `0x24cd630`, `0x24da590` | quantity VecDeque search and wrap copy | all |
| `0x24cddc0`, `0x24db830` | account VecDeque::remove and its wrap copy | 227 / 243, 458 / 566 |
| `0x243f3e0` → `0x1d60b80`, `0x1d4d120`, `0x1ccdf40`, `0x1cbbd80`, `0x1cc6c80` | quantity B-tree remove and rebalancing | see records |
| `0x243f9d0` → `0x26e10e0`, `0x1d64360`, `0x1d4fa10`, `0x1cba190` | account B-tree remove and rebalancing | see records |
| `0x237a500`, `0x244ea80` | quantity tree to VecDeque collector, dying iterator | 615 / 849, 582 / 938 |
| `0x236de50`, `0x2442b80`, `0x2470130`, `0x247f960` | account tree collector and drop | see records |
| `0x2df6730` | error drop (code 212 leaves through its jump table) | 52 / 488 |

Layouts set up in memory and read back (the B-tree reader checks every node's
length, parent pointer and parent index):

- owner `+0x18`: the account map, a VecDeque (cap, ptr, head, len) of 56-byte
  entries (20-byte account, 4 bytes padding, 32-byte store at `+0x18`), or a tree
  (`i64::MIN`, root, height, len). Account tree nodes: stores at `+0`, parent at
  `+0x160`, keys at `+0x168`, parent index `+0x244`, length `+0x246`, edges
  `+0x248`; leaf `0x248` bytes, internal `0x2a8`.
- a quantity store: a VecDeque of 112-byte entries (8-byte key, 104-byte value) or a
  tree with the same tag. Quantity tree nodes: parent at `+0`, keys at `+8`, values
  at `+0x60`, parent index `+0x4d8`, length `+0x4da`, edges `+0x4e0`; leaf `0x4e0`,
  internal `0x540`.

Observed control flow of `0x2d2d020(out, owner, account, key)`:

1. `0x2d2f510` (first store) is called first. Unless its result tag at `+8` is 2,
   the result is copied to `out+0x10` with `out[0] = out[8] = 0` (`0x2d2d149`).
   Here it is a stub that only writes a result. The native first store can change
   side one (owner `+0x38`) before step 2, whatever the final result:
   `RE-004-node115-spot-quantity-first-store-replay` interprets it from its entry.
   Steps 2 to 5 describe side two only.
2. The account is looked up in the account map (tree search `0x2d2d097`, ring
   search `0x24c55a0`). A miss returns error 212 (`0x2d2d616`) and leaves side two
   unchanged.
3. Ring store: a key miss returns 212 and leaves side two unchanged. A hit is removed by
   shifting the shorter side (`0x2d2d2cc`). Tree store: `0x243f3e0` removes the
   key, then a tree with fewer than 32 entries (`0x2d2d417`), hit or miss, becomes a
   ring through `0x237a500`, which stops at the first value whose byte `+34` is 2
   (the `Option` niche). The remaining nodes are freed.
4. A removed value whose byte `+34` is 2, or none, returns 212 (`0x2d2d610`) and
   the deletion stands.
5. Otherwise `out = (0, 1, value)` (`0x2d2d6b4`). If the store is now empty
   (`0x2d2d6a9`), the account is erased first: ring `0x24cddc0`, or tree
   `0x243f9d0` followed by demotion of an account tree below 32 accounts
   (`0x2d2d772`, `0x236de50`). The erased store's buffer is freed.

Both routes pass (out, owner, account pointer, key). The signal route copies the
20-byte account to its own stack first (`0x2d32b12`). An error is dropped through
`0x2df6730`; the payload word `(1<<63)+2` that `0x2d30eb0` passes is negative,
so nothing is freed. An Ok result with `out[8] == 1` goes to `0x2a81550` with
the removed value, otherwise to `0x2a80cb0` (`0x2d32c3d`). The converted route
drops an error the same way (`0x2d30629`) and does not read an Ok result
(`0x2d305b8`, `jne 0x2d3062e`).

The 191 uninterpreted bytes of `0x2d2d020`:

- `[0x2d2d485, 0x2d2d489)` and `[0x2d2d819, 0x2d2d81d)`: an empty-root tree. The
  generator builds no empty-root trees.
- `[0x2d2d4d6, 0x2d2d51d)`: a second drain for the demoted tree's root. The root is
  cleared at `0x2d2d431`, so this cannot run.
- `[0x2d2d80c, 0x2d2d819)`: the account ring erase returning nothing, impossible
  right after a hit.
- `[0x2d2d8d2, 0x2d2d8e1)`: dropping an erased tree store. An emptied tree store
  has already been demoted to a ring.
- `[0x2d2d905, 0x2d2d959)`: unwinding.

## Implementation and comparison

No crate code changes. `tests/removal_vectors.rs` builds `SideTwoAccounts` from each
vector, calls `remove_quantity(account, key)` and compares:

- the result: error 212, or the removed value and `cleanup_account`;
- the final state: outer kind, account count, target store kind and length, and an
  FNV-1a 64 digest of every account's bytes, store kind and entries.

The ring/tree shapes, capacities and heads in the vectors apply to the native
layout only. The model compares logical content.

Vectors: 1,536 cases (seed 3908). 1,401 take the second-store route and are in
`removal_vectors.tsv`. The 135 first-store results agree between native and
the Python reading but have no Rust counterpart.

- Account maps: 889 rings and 512 trees, with 1 to 143 accounts. Trees use random
  valid shapes biased to minimum-size nodes, 32 accounts is frequent, and 65
  targets are missing.
- Target stores: 459 rings (0 to 64 entries) and 877 trees (1 to 230 entries;
  91 vectors have a height-2 tree). 10% of the stores hold one value with the absent niche.
- Removal keys: first, last, the absent-niche entry, random hits, and misses
  below, above and between the keys.

| Outcome | Count |
|---|---:|
| Ok | 1,138 |
| error 212 | 263 |
| account erased | 160 |
| account tree demoted | 48 |
| quantity tree demoted | 361 |
| absent-niche value removed (error, deletion stands) | 46 |
| demotion collection stopped at an absent value | 22 |

Allocator traffic: 389 cases allocate and 646 free, 1,734 blocks in all. Every
freed block was a known node or buffer, freed once, and no surviving map
references a freed block.

Signal route: `0x2d32af0` reaches the same result and state on all 1,536 cases.
That is 263 errors dropped and returned, 1,138 removed values at `0x2a81550`
and 135 first-store results at `0x2a80cb0`.

Controls, each of which must change at least one result:

- byte patches in `0x2d2d020`, as (changed results, interpreter errors):
  - quantity-tree demotion below 33 (98, 0);
  - absent removed value accepted (123, 0);
  - account cleanup with a non-empty store (1,138, 0);
  - account-tree demotion below 33 (1, 0);
  - store offset `+0x18`→`+0x10` in account ring entries (149, 681);
- Python spec mutants: no tree demotion (363), demotion at 32 (98), collection past
  an absent value (24), cleanup after an absent value (46), emptied account kept
  (160), no account-tree demotion (48);
- `controls.py` plants eight wrong rules in a scratch copy of the crate. They are:
  tree demotion at 32, collection past an absent value, ring or tree removal
  accepting an absent value, no demotion on a miss, an emptied ring store not
  signalled, an emptied account kept in the ring, and account-tree demotion at
  31. Each is rejected and the unmodified copy passes;
- `corrupted_removals_are_rejected` flips the result or one digest digit of every
  vector, and all 1,401 are rejected.

## Results and limitations

- 1,401/1,401 second-store vectors match:
  - `SideTwoAccounts::remove_quantity` reproduces the result, the account erase and
    both demotions;
  - `SideTwoStore::remove_quantity` handles the tree stores;
  - `remove_side_two` handles the 459 ring stores (now validated).
  No divergence was found.
- The per-store continuations in `schedule_quantities` (`RingRemoval`,
  `TreeRemoval`, `ConvertedRemoval`) leave the account erase to their caller
  through `cleanup_account`. Native `0x2d2d020` does both in one call. Nothing
  here checks that every caller of the per-store API completes the erase.
- Limits: the first store is a stub. The converter calls end the signal-route
  run. Panics, allocation failure and unwinding are not exercised. Keys are unique
  and sorted. Some helpers are reached only in part, and these not at all
  (`records.json`): `0x1cc3d00`, `0x1c578c0`, `0x26ad260`, `0x2307350`, `0x23261c0`
  and `0x23060e0` (account-tree rebalancing and drop variants), `0x2471630`
  (dropping an erased tree store), and `0x2df7230` and `0x2dfd080` (other error
  variants).
- Correction after the review of `7afb68d0e6`. Its commit message said that every map
  helper `0x2d2d020` reaches runs from its own bytes, and that an account or ring-key
  miss gives error 212 with nothing changed. Both statements hold for the second store
  only:
  - `0x2d2f510` (1,387 B) and its subtree were stubbed;
  - 9 of the 33 helpers in `helpers_interpreted_bytes` were not reached;
  - the native first store changes side one before the second-store lookup. With the
    first store real, `RE-004-node115-spot-quantity-first-store-replay` finds side one
    changed in 196 of 472 error results.
  The vectors, the side-two results and the signal-route results here are unaffected.
- No compiled-code comparison and no gate requested.
- Next: the first store is replayed in `RE-004-node115-spot-quantity-first-store-replay`.
  Run `0x2d301b0`'s converted route with `0x2d2d020` real.
