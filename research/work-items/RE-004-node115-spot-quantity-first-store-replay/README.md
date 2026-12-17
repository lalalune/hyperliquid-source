# RE-004: machine replay of #115 `0x2d2f510`, the first-store quantity removal, and of `0x2d2d020` with no stubbed callee

- Component ID: RE-004 `assets` ([#3908](https://github.com/lalalune/hyperliquid-source/issues/3908)).
- Target release and full SHA-256: Linux x86-64 node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit: based on `5082717775`. No reference source. The container names
  (`VecDeque`, `BTreeMap`, entry, `OccupiedEntry::remove_entry`) are inferred from
  interpreted behaviour, node layouts and the `base/src/l1_map/entry.rs` location
  that `RE-001-node115-foundation-closure` records for `0x2424e80`. No code was copied.
- Claim status: observation for the FDE extents, the reachable set, anchors, call
  edges, relocated words and every interpreted result. Role names (side one, first
  store, entry, promotion, demotion) are inferences.
- Scope included:
  - `0x2d2f510` from its entry, as `0x2d2d020` calls it at `0x2d2d049` with
    (out, owner, account, key);
  - `0x2d2d020` from its entry with every callee real, so both stores run;
  - the four fixtures named in the review of `7afb68d0e6`;
  - on the crate side, `SideOneAccounts::remove_quantity` and `remove_spot_quantity`.
- Scope excluded:
  - the callers' handling of the result. The signal route `0x2d32af0` and the
    converted route `0x2d301b0` are covered, with the first store stubbed, by
    `RE-004-node115-spot-quantity-removal-replay`;
  - allocation failure, panics and unwinding (those exits halt);
  - duplicate or unsorted keys, rings of more than 64 accounts, and every progress gate.

## Why

The review of `7afb68d0e6` (`RE-004-node115-spot-quantity-removal-replay`) found that
its rule "an account miss or ring-key miss gives error 212 with nothing changed" was
derived with `0x2d2f510` stubbed. The native first store runs before the second-store
lookup and can change side one at owner `+0x38`. As the review asked, this packet
interprets `0x2d2f510` and its account entry `0x2db1cb0` from their entries with
non-empty side-one fixtures. It then states the rules for the whole of `0x2d2d020`.

## Reproduce

Run from the repository root on Linux x86-64 with the hydrated artifact. The
interpreter is `tools/x86_115.py`, which reads the ELF as data. Observed versions:
Python 3.12.3, rustc 1.95.0 and 1.94.1.

```sh
p=research/work-items/RE-004-node115-spot-quantity-first-store-replay
c=src/node115-spot-scalar-conversions/Cargo.toml
python3 -B $p/verify.py --check   # without --check it rewrites records.json and the vectors
cargo +1.95.0 test --offline --locked --manifest-path $c --test first_store_vectors
cargo +1.94.1 test --offline --locked --release --manifest-path $c --test first_store_vectors
python3 -B $p/controls.py         # nine planted model errors must each fail the test
(cd $p && sha256sum -c MANIFEST.sha256)
```

`verify.py` takes about 50 s and is deterministic (seed 3908, 1,200 cases plus the
four review fixtures). `offline.log` holds the observed output.

Before interpreting, it checks:

- the input digest;
- the reachable set. It follows decoded direct calls, tail jumps and calls through
  RELATIVE slots from `0x2d2d020` and stops at the stubs. The result must equal `REAL`:
  76 functions with exact FDE extents, 58,216 bytes;
- the stub edges. The closure leaves `REAL` only for the allocator (`0x6355830`,
  `0x635de30`), unwinding (`0x63f0a50`), the landing-pad drop `0x2dee0a0` (called
  only from `0x2d2d929`), the VecDeque grow `0x231e050` and nine panic entries;
- the 40 relocated words that `REAL` reads or calls through: 13 RELATIVE code
  slots, the GLOB_DAT imports memcmp, memcpy and memmove, and 24 RELATIVE data words;
- 14 direct-call destinations and 36 byte anchors.

## Evidence

Layouts set up in memory and read back. The B-tree reader checks every node's length,
parent pointer and parent index.

- Side one at owner `+0x38` (`0x2d2f529`) has the same account-map layout as side two
  at `+0x18`. It is a ring (cap, ptr, head, len) of 56-byte entries: a 20-byte
  account, 4 bytes of padding and a 32-byte store at `+0x18`. Or it is a tree
  (`i64::MIN`, root, height, len) with stores at node `+0` (stride 32), parent
  `+0x160`, keys `+0x168`, parent index `+0x244`, length `+0x246` and edges `+0x248`.
  Leaves are `0x248` bytes and internal nodes `0x2a8`.
- A side-one store is a ring of 96-byte rows (`0x2d2f67a`): an 8-byte key and an 88-byte
  value whose byte 8 is the `Option` niche (`0x2d2f687`). Or it is a tree with parent
  at `+0`, keys at `+8`, values at `+0x60` (stride 88), parent index `+0x428`, length
  `+0x42a` and edges `+0x430` (`0x243fdd6`, `0x243fe2d`). Leaves are `0x430` bytes and
  internal nodes `0x490` (`0x243ff03`).

Observed control flow of `0x2d2f510(out, owner, account, key)`:

1. The entry `0x2db1cb0(entry, owner+0x38, account)` (`0x2d2f535`):
   - an account tree below 32 accounts becomes a ring first (`0x2db1cdd`, collector
     `0x23590b0`), and its nodes are freed;
   - it searches a ring with `0x24c55a0`. A miss in a ring of 64 or more accounts
     builds a tree (`0x2db1dae`, `0x23a8ae0`): the rows are collected (`0x2364270`),
     stably sorted (`0x4f40410`) and bulk-pushed (`0x1d38ed0`), and the old buffer is freed;
   - it searches a tree by 20-byte memcmp (`0x2db1f05` to `0x2db1f82`).
   An account that is still missing gives tag 2 at `out+8` (`0x2d2f5a6`). The
   representation change stands.
2. Ring store: the binary search `0x24c6240` runs. A miss gives tag 2 (`0x2d2f5f9`) and
   goes straight to the empty check. A hit is removed by shifting the shorter side
   (`0x24dfef0`). A removed value whose byte 8 is 2 reads as nothing, and the deletion stands.
3. Tree store: `0x243fdb0` removes the key. An absent-niche value reads as nothing
   (`0x243ff51`), and the deletion stands. Then a tree below 32 rows becomes a ring
   (`0x2d2f789`) on a hit or a miss. The collector `0x2346150` stops at the first value
   whose byte 8 is 2, and `0x2442070` frees what is left.
4. The 88-byte result is copied to `out`, with its tag at `out+8`.
5. If the store is now empty (`0x2d2f63b` ring account, `0x2d2f947` tree account), the
   account is erased through `OccupiedEntry::remove_entry` `0x2424e80` (`0x2d2f976`).
   This happens after a hit or a miss, and the store's buffer is freed. The account map
   is not demoted afterwards, so a side-one tree can stay below 32 accounts (7 cases).

The check at `0x2d2f71d` (`cmp r12b,2`) has no observable effect on the result. When
value byte 8 is 2, both of its branches leave the tag byte at 2. A byte patch there
changed no result, so it is not used as a control.

`0x2d2d020` reads the first store's tag at `0x2d2d04e`. If it is not 2, `out` is
`(0, 0, value)` (`0x2d2d149`). Otherwise the second store runs as
`RE-004-node115-spot-quantity-removal-replay` describes.

Rules for the whole of `0x2d2d020`, observed on 1,200 cases:

| Observation | Count |
|---|---:|
| side-one value returned | 263 |
| side-two value returned | 465 |
| error 212 | 472 |
| side one changed although the result is 212 | 196 |
| side-two account missing or ring-key miss, and side two unchanged | 363 / 363 |
| side two changed with 212 (tree-store demotion on a miss, or an absent-niche removal) | 77 |
| side-one account tree demoted by the entry | 220 |
| side-one ring promoted to a tree | 56 |
| side-one account erased, of which after a miss | 95, 71 |
| side-one quantity tree demoted | 173 |

So "error 212 with nothing changed" holds for side two only: when the account is
missing from side two or the key misses its ring store. Side one can change on any
call, whatever the result.

Review fixtures. Side two holds only account 9; the call removes key 5 of account 7.
Every fixture returns error 212 and leaves side two unchanged:

| Side one before | After (words at owner `+0x38`) | Frees |
|---|---|---:|
| ring of 1: account 7, empty store | `(1, ptr, 0, 0)`: account erased | 0 |
| leaf tree of 3 accounts | `(3, buf, 0, 3)`: ring | 1 (the leaf) |
| ring of 64 accounts | `(i64::MIN, root, 1, 64)`: tree | 2 |
| empty ring | `(0, 8, 0, 0)`: unchanged | 0 |

Interpreted bytes (reached / FDE size, from `records.json`): `0x2d2d020` 2,174 / 2,361;
`0x2d2f510` 1,123 / 1,387; `0x2db1cb0` 798 / 984. In all, 52 of the 76 functions are
reached (32,490 of 58,216 bytes). The stable sort reaches 132 / 306 bytes at `0x4f40410`
and 583 / 1,807 at `0x4f7b520`. Its helpers `0x4e800b0`, `0x5400140` and `0x4e62800` are
not reached; the rows a promoted ring supplies are already sorted. `records.json` lists
all 24 unreached functions.

The 264 uninterpreted bytes of `0x2d2f510`:

- `[0x2d2f84d, 0x2d2f891)`: a second drain of the demoted tree. Its root is cleared at
  `0x2d2f7a3`, so this cannot run;
- `[0x2d2f9a5, 0x2d2fa13)`: dropping an erased tree store. An emptied tree store has
  already become a ring;
- `[0x2d2fa25, 0x2d2fa7b)`: the "Out of bounds access" panics and unwinding.

The 186 uninterpreted bytes of `0x2db1cb0`:

- `[0x2db1dfa, 0x2db1e07)`, `[0x2db1e48, 0x2db1e74)` and `[0x2db1ec0, 0x2db1ecf)`:
  dropping the placeholder that replaces a promoted ring. It is always an empty,
  unallocated ring (`0x2db1dc8`, `0x2db1dd3`);
- `[0x2db1faf, 0x2db1fb2)`: a tree search with no root. An empty-root tree is demoted
  first;
- `[0x2db1f6e, 0x2db1f70)`: padding;
- `[0x2db201b, 0x2db2088)`: unwinding.

Fixtures cover empty-root trees (root pointer 0) for side-one account maps and for
stores on both sides, empty stores, and account maps of 0 to 143 accounts. Stores hold 0 to 230 rows, and 10% of them hold one
absent-niche value.

## Implementation and comparison

New in `src/node115-spot-scalar-conversions/src/lib.rs`: `SideOneRing`,
`SideOneStore`, `SideOneAccounts::remove_quantity` (`0x2d2f510`), `SpotRemoval` and
`remove_spot_quantity` (`0x2d2d020`). The second store reuses
`SideTwoAccounts::remove_quantity` unchanged.

`tests/first_store_vectors.rs` builds both maps from each vector, calls
`remove_spot_quantity` and compares:

- the result: the side-one value, or the side-two value and `cleanup_account`, or error 212;
- per side, the final account-map kind, account count and target store, and an FNV-1a 64
  digest of every account's bytes, store kind and entries.

Ring capacities, heads and tree shapes in the vectors apply to the native layout only.
The model compares logical content. All 1,200 vectors match: 263 side one, 465 side two
and 472 errors.

Controls, each of which must change at least one result (counts from `records.json`):

- byte patches in the first store, interpreted from its entry:
  - account-tree demotion below 33: 53;
  - promotion at 65 accounts: 57;
  - quantity-tree demotion below 33: 43;
  - ring-account erase with a non-empty store: 549;
  - tree-account erase with a non-empty store: 114;
- Python spec mutants:
  - no entry demotion: 221;
  - entry demotion below 33: 53;
  - no promotion: 57;
  - promotion at 63: 31;
  - no store demotion: 175;
  - collection past an absent value: 13;
  - absent value returned: 7;
  - emptied account kept: 96;
  - no erase after a miss: 69;
  - demotion after the erase: 7;
- `controls.py` plants nine wrong rules in a scratch copy of the crate. They are:
  demotion at 32 accounts, no promotion at 64, store demotion at 31, collection past an
  absent value, an absent value returned, an emptied ring or tree account kept, no erase
  after a miss, and the second store skipped. Each is rejected and the unmodified copy passes;
- `corrupted_vectors_are_rejected` changes the result or one digit of either side's
  digest in every vector, and all 1,200 are rejected.

## Results and limitations

- 1,200 of 1,200 cases and the four review fixtures match the Python reading, both for
  `0x2d2f510` from its entry and for `0x2d2d020` from its entry. Side one agrees between
  the two entries, and the Rust model reproduces every vector. No divergence was found.
- This corrects the second-store packet. In `RE-004-node115-spot-quantity-removal-replay`,
  the no-change rule applies to side two only.
- Limits:
  - the allocator always succeeds. Panics and unwinding are not exercised;
  - keys are unique and sorted, and rings hold at most 64 accounts;
  - 24 reachable functions are not reached (`records.json`). These include the sort
    fallbacks for unsorted input, landing-pad drops and drop variants of erased tree stores;
  - the callers' use of a side-one value (`0x2a80cb0` on the signal route) is not run here.
- No compiled-code comparison and no gate requested.
- Next: run the converted route `0x2d301b0` with `0x2d2d020` real (its call at
  `0x2d305ab`), now that both stores are interpreted.
