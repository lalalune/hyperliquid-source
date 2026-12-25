# RE-009 #11359: tree-backed map layouts for Slots 8 (`bridge2`) and 10 (`c_staking`)

- Component ID: `abci`, `hl-node` #115 compact state-root inputs under #11359 (synchronization and validation with the real formats).
- Target release and full SHA-256: Linux x86-64 node #115, `artifacts/node/115/hl-node`, 105,896,032 bytes, `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Claim status: observation for the ELF bindings below, re-derived from `artifacts/node/115/hl-node` and executed offline via `tools/x86_115.py` by `verify.py`. The Rust readers are independently authored with `#![forbid(unsafe_code)]`. Real live-captured `#115` state-file parity and progress gates remain unchanged.

## Scope closed

Previously Slots 8 (`bridge2.rs`) and 10 (`c_staking.rs`) read their maps only through ring-buffer `Reader::records`, returning `None` whenever any map transitioned into its `#115` B-tree representation (`capacity == NATIVE_MAP_TREE_TAG`).

This work item extracts all 7 remaining new `#115` B-tree map node layouts across Slots 8 and 10 (plus reuses 12 existing `Collection` layouts), closing **100% of inhabited `SmallMap` B-tree representations across all 59 Exchange slots**:

| Slot | Map | Tree Iterator VA | Ring `(stride, val_off, key)` | Tree `(parent, keys, values, val_w, len, edges)` |
|---|---|---|---|---|
| 8 | `BridgeTrackerFirstOuter` | `0x37c7af0` | `(136, 64, 64)` | `(0x2c0, 0x0, 0x2c8, 72, 0x5e2, 0x5e8)` |
| 8 | `BridgeTrackerFourthOuter` | `0x37ca060` | `(48, 8, 8)` | `(0x0, 0x8, 0x60, 40, 0x21a, 0x220)` |
| 8 | `BridgeEntries` | `0x37cb820` | `(104, 64, 64)` | `(0x2c0, 0x0, 0x2c8, 40, 0x482, 0x488)` |
| 8 | `BridgeTimes` | `0x37cbe90` | `(48, 32, 32)` | `(0x160, 0x0, 0x168, 12, 0x1ee, 0x1f0)` |
| 10 | `CStakingAddr40` | `0x37c6bf0` | `(64, 24, 20)` | `(0x0, 0x1c0, 0x8, 40, 0x29e, 0x2a0)` |
| 10 | `CStakingHashes` | `0x37c2cc0` | `(160, 32, 32)` | `(0x6e0, 0x580, 0x0, 128, 0x6ea, 0x6f0)` |
| 10 | `CStakingEvents` | `0x37cab00` | `(48, 20, 20)` | `(0x0, 0x8, 0xe4, 28, 0x21a, 0x220)` |

### Uninhabited `NoVoter` B-tree iterators proven unreachable in `#115`

Three remaining unit-key tree iterators (`0x37c6450` in `bridge2::Members::Records`, `0x37c9b00` in `bridge2::Members::Units`, and `0x37cd3f0` in `c_staking::tracker::inner::right`) unconditionally call `0x34affe0` (`panic` string at `0x797d20`: `"attempted to instantiate uninhabited type \`hard_quorum_policy::NoVoter\`"`) on any non-empty B-tree. Retaining ring-only rejection on those three uninhabited maps matches `#115` behavior.

## Offline `#115` execution & Rust parity

Running `python3 research/work-items/RE-009-i11359-compact-tree-maps-batch3/verify.py --check` executes both `#115` slot visitors in ring and height-1 B-tree representations via `tools/x86_115.py` and confirms byte-identical 32-byte BLAKE3 reduction roots:

- Slot 8 (`0x44e7090`): `20d655c73e5ddca722cbf67b037cac8b12414a480cccac3621dda0dc75882a88`
- Slot 10 (`0x3d26c30`): `b6af68c19f5fe8b54401b531a218a1557c1ab6798852c72f03e2dfd8bd2dc1f6`

`src/hl-node/tests/checkpoint_tree_maps_batch3.rs` verifies exact 32-byte BLAKE3 parity on both ring and height-1 B-tree encodings across all 59 slots and checks 5 negative controls (missing roots, corrupt parent backlink, corrupt `parent_idx`, duplicate key across nodes) isolating each slot.
