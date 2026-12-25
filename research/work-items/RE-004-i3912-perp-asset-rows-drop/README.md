# RE-004 #3912 - drop of the PerpMeta `universe` rows (0x485a190, assets)

Linux x86-64 node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
The captured binary is read as data, never executed.

## Result

`0x485a190..0x485a241` (177 B) is `drop_in_place::<Result<Vec<PerpAssetInfo>, rmp_serde::decode::Error>>`. Compiled from
source it equals the node in all 161 bytes outside its 4 relocations, and each relocation resolves.

The window was registered for action-wire as the same drop over `(PerpCoin, MarginTableId)` rows, a type the Action crate
no longer has. The body alone does not tell the two apart: both rows are 32 bytes with one string at the start. The
callers do:

| Function | What it is | How it is known |
|---|---|---|
| `0x4be2cc0` (10,845 B) | rmp-serde `any_inner` for the `PerpMeta` visitor | [perp-meta-rmp-decoders](../RE-004-node115-perp-meta-rmp-decoders/), matched from source |
| `0x4a34f10` (1,969 B) | rmp-serde `any_inner` for the `Vec<PerpAssetInfo>` visitor | called by `0x4be2cc0` at +0x1e9 and +0x37b; the same build equals it in all 1,821 bytes outside relocations |
| `0x485a190` | this drop | called by `0x4a34f10` at +0x76d, +0x77c and +0x79e, and by no other direct call or jump in `.text` |

The code of `0x4a34f10` is shared: readers of other row types compile to the same bytes, so its window stays with
`foundation` and is not changed here. That the drop belongs to `PerpAssetInfo` follows from the caller `0x4be2cc0`.

## Change to the registry

The window keeps its id and moves from action-wire to assets. Its base is the body built here;
[action-wire-relocations-wave3](../RE-010-i3912-action-wire-relocations-wave3/) places one of its relocations, as before. No bytes
are newly credited.
[direct-action-decoders](../RE-010-i3912-direct-action-decoders/) keeps the old record, and its `--build` now requires the
other 81 records to be rebuilt from current source and this one to be absent.

## Limits

- The harness is the one of perp-meta-rmp-decoders, unchanged. Names of its types that have no string in the node are inferred.
- The data window of the jump table at `0x7f3b38` still names action-wire.
- Controls: the drops for rows of `SubAccount` and `ExtraAgent` have the same length and differ in other bytes; a
  corrupted body is rejected ([offline.log](offline.log)).

## Replay

    P=research/work-items/RE-004-i3912-perp-asset-rows-drop
    python3 -B $P/rebuild.py --check
    python3 -B $P/rebuild.py --negatives
    python3 -B $P/rebuild.py --rebuild

The last two need cargo +1.95.0 and the vendored crates under src/ (offline). No gate changes.
