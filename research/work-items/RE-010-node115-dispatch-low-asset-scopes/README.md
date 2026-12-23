# RE-010 #3924 · Group selection for eleven action check arms

Action-dispatch, Linux x86-64 node #115, linked ELF VAs. Base
`dfb4bfb5180253dd573c54ca06e655dfa1ee3083`. Input
`artifacts/node/115/hl-node` SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static comparison only.

## Observations

The [action check](../RE-010-node115-action-check-2bdb920/README.md)
at 0x2bdb920 indexes the 92-entry table at 0x60a1f0. Five previously
unregistered callees share one classifier and one group computation.

| Arm | Inferred action | Call | FDE start | Bytes | Asset u32 load |
| --- | --- | --- | --- | ---: | --- |
| 12, 35–39, 89 | Modify, TwapCancel, TwapOrder, UpdateIsolatedMargin, TopUpStrictIsolatedMargin, UpdateUserLeverage, TrailingStopOrder | 0x2bdba7c | 0x25e3b00 | 323 | action +64, 16, 80, 16, 32, 12, 88 respectively |
| 14 | Order | 0x2bdb9a4 | 0x25e4260 | 548 | 56-byte row +32 |
| 2 | BatchModify | 0x2bdb9ec | 0x25e4030 | 548 | 80-byte row +56 |
| 3 | Cancel | 0x2bdba40 | 0x2608f40 | 564 | 16-byte row +8 |
| 4 | CancelByCloid | 0x2bdb9ce | 0x250f3d0 | 580 | 20-byte row +16 |

Both cancellations reject counts above 10,000 before classification with
tag 0x158 and the vector address. BatchModify has a guard in the caller.
Each classifier call passes the u32 and context offsets +0x7c0 and +0x90.
A failure propagates the 112-byte error. Success (0x1a2) with kind 1 gives
0x174. For kind 0, multiply-high by 0x346dc5d63886594b then shift by 11
selects the quotient by 10,000. The tree admits each quotient once.
Empty batches give a present empty set. These are selection paths, with
no execution or mutation of the exchange.

## Rust comparison and evidence

Names follow the [arm map](../RE-010-node115-dispatch-switches-aligned/arms.tsv).
Rust models the collectors as a BTreeSet of u64 groups and the rows by
observed stride. It reuses the MIT [RE-004 B19 classifier](../RE-004-i3908-b19-wire-asset-and-scaled-product/README.md)
through path modules. lib/err.rs adapts its error layout to include 0x158
and 0x174. The compact error model gave a 360-byte classifier. The wider
layout preserves its 558-byte extent and all bytes outside seven relocation
fields. That classifier is already registered and earns no credit here.
Creating the iterator before the set on the cancellation paths preserves
the early vector load. Doing this for Order and BatchModify instead moved
the vector reads before the two empty-tree stores and failed comparison.

Two fresh offline builds. Five complete FDEs, 2,563 bytes, 2,452 raw equal,
2,443/2,443 equal outside fields, zero raw-identical functions, five
relocation-qualified, zero unmatched over these five. See records.json for
individual raw comparisons, target bytes, caller blocks, source hashes and
field destinations. rebuilt.hex concatenates unchanged linked functions.
There are six four-byte displacements per function, each with addend -4.

* GOTPCREL calls resolve through RELATIVE to the classifier at 0x46aac00
  (slot 0x64e5b38) and cleanup panic at 0x1680cab (0x64df4c0).
* PLT32 calls reach vacant insertion at 0x26d59a0, map drop at 0x24722c0
  twice and the _Unwind_Resume PLT entry at 0x63f0a50. The verifier
  follows the JUMP_SLOT on both sides. The tree and cleanup destinations
  also occur in the [vault selector](../RE-010-node115-dispatch-low-vault-scope/README.md).
* All linked calls must reach their named symbol, directly or through
  the checked slot. Mutation controls redirect each call on both sides,
  change the spot error, substitute relocation metadata and lower the
  cancellation limit.

## Limits

The B19 spot lookup and outcome helpers remain model boundaries. The
positive spot path is covered by static comparison only. The Rust tests
exercise perp boundaries, duplicates, first-error precedence and both
cancellation limits. Actual row types, unobserved error payloads, complete
helper and unwind identity and the enclosing dispatcher remain open.
No gate change. Next investigate the ordered u32 input tree at 0x25e3c50.

## Reproduce

Python 3.12.3, pyelftools 0.33, GNU objdump 2.42 for inspection, rustc
1.95.0 (59807616e 2026-04-14), edition 2021, opt-level 3, checked overflow,
thin LTO, 16 CGUs with 256 for the classifier following B19, vendored
tikv-jemallocator 0.6.0 (two existing cfg warnings), --emit-relocs.

```sh
p=research/work-items/RE-010-node115-dispatch-low-asset-scopes
python3 -B "$p/verify.py" --rebuild
CARGO_HOME=$(mktemp -d) CARGO_TARGET_DIR="$PWD/work/scope" cargo test --offline --locked --manifest-path "$p/Cargo.toml"
python3 -B -m unittest -v tests.test_dispatch_low_asset_scopes_115
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

2026-12-22: the shared classifier lib (dispatch-low-asset-scopes/lib) includes RE-004 harness files, which since f67f0d4da0 call crate::spot_meta; lib.rs now includes spot_meta.rs too, so the lib builds again. The packet was regenerated with verify.py --rebuild --write: linked addresses and ThinLTO symbol hashes moved, every count of equal bytes outside relocation fields is unchanged, and raw-equal counts changed only where a relocation field now happens to share a byte with the node (offline.log).
