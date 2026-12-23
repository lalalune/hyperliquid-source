# RE-007 node #115 dex-registry: layout-B (St1) cancel and tracker twins, 11 windows

Issue #3920. MIT. Status: partial (11 windows relocation-qualified; the module gate stays open).

## What this packet shows

The probe in `probe/` is the source of the earlier layout-A packets
(RE-007-node115-dex-registry-cancel-assets, -cancel-user-orders, -tracker-apply)
with one change: the state head is 0x7c0 bytes instead of 0x1330, so every
state field sits 0xb70 lower (clearinghouses Vec +0x7c0, perp_dexes Vec +0x3ac0,
spot books +0x3ad8, spot extra +0x3ce8). Layout A is kept as `--cfg st_a`.

Observation: node #115 has two more copies of each of the three layout-A
functions, and all of them use the layout-B offsets:

| window | bytes | function | caller |
|---|---|---|---|
| 0x55ac2e0 | 913 | cancel_assets | 0x55b8420 |
| 0x2c472c0 | 913 | cancel_assets | 0x2c4d2f0 |
| 0x54dcfe0 | 1290 | cancel_user_orders | 0x55ac2e0 and others |
| 0x2bf9910 | 1290 | cancel_user_orders | 0x2c472c0 and 3 others |
| 0x5aedc50 | 820 | tracker apply | 0x556caa0 |
| 0x2753b90 | 820 | tracker apply | 0x2c2e230 |

The rebuild also produces five std monomorphizations, tagged `foundation` /
dependency `rust-core` in their own shard (2026-12-23 owner fix: the two
`in_place_collect` windows are `alloc::vec` items and are now tagged `rust-alloc`). These are `try_process` into
BTreeSet of u64 (0x50f9920, 0x50fb0e0, 0x2784e50, one per cancel_assets copy;
0x50f9920 belongs to the layout-A copy 0x55ac680) and `in_place_collect`
(0x5b302c0, 0x5b30620).

Inference: these are the same functions instantiated for a second state type
(or a second copy of the crate). Each copy has its own callees, and those are
relocation fields that are not credited here. Unknown: which state type is
layout B, and why the 0x2xxxxxx copies exist.

Already registered: the three `try_process` windows (0x50f9920, 0x50fb0e0,
0x2784e50) were registered from source by RE-010-node115-btreeset-key-collect
before this packet landed. They stay in `records.json` (field
`already_registered_as`) as a cross-check and are not credited here.

## Method

`python3 verify.py` checks the committed bodies against node #115 outside
relocations and flips every other byte. `python3 verify.py --rebuild` rebuilds
the probe with rustc 1.95.0 and re-runs the controls. Relocation fields are left
masked; none of them is filled from #115.

Controls (all in offline.log): `--cfg st_a` (layout A) keeps the lengths but
fails all six first-party windows. `cancel_nounwind` gives 897 B against 913.
`plain_target` gives 1296 B against 1290. `fill_plain` gives 820 B, not
qualified. The std windows do not depend on these controls.

Not matched: BTreeSet from_iter (0x53497f0 / 0x5347b00, 480 B) builds to 346 B
here; the Vec drop 0x5b4b300 (119 B) also qualifies but is not registered
because its element type is not pinned.
