# RE-006 · Second field of the activation result: the engine's per-owner map of cancelled makers

- Component ID: `orderbook` (issue 3915, behavior gate: trigger orders and matching), task
  RE-006. The Rust side is in the `exchange` crate, where the activation model is.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`,
  SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Reference commit: `origin/main @ 7a9b049293` plus PR #12682 (activation twin). No reference
  source.
- Claim status: **observation** for the decoded rings (`cancel_map.tsv`, read from the
  interpreted target's result), for the instruction bytes listed below, and for the target and
  Rust controls. **Inference** for the name ("makers cancelled or removed while matching") and
  for case 0 of the jump table, because no vector reaches it.
- Scope: the result words `+0x18..+0x38` of `0x58f1c20` in its Ok case, on the 38 sequences of
  [`RE-006-i3915-trigger-activation`](../RE-006-i3915-trigger-activation/README.md). This
  replaces the mask of
  [`RE-006-i3915-activation-model`](../RE-006-i3915-activation-model/README.md) with a comparison.
  Excluded: the same field in the result of an ordinary placement (`0x5901dd0`, not printed by
  the whole-match vectors), and the ring head as a Rust value (see Limits). No byte windows, no
  gate change.

## Findings

1. **Layout.** Result `+0x18 cap`, `+0x20 ptr`, `+0x28 head`, `+0x30 len` is a ring (the L1Map
   form of the other book maps) of 0x30-byte elements. Each element holds the owner `[u8;20]` at
   `+0` and a `Vec<u64>` `{cap, ptr, len}` at `+0x18`. An empty map is `{0, 8, 0, 0}`. The
   activation packet printed `+0x28` as "length". It is the **ring head**: 3 when the map holds
   one owner (an insertion at the front of a fresh 4-slot ring), 0 when the map is empty.
   `+0x30` is the length.
2. **Producer.** `0x58f1c20` copies its result from the stack at `0x58f3cfd..0x58f3d09`. The ring
   belongs to the engine `0x5901dd0`. The dispatch `jmp` at `0x59033eb` through the table at
   `0x936ee0` (index: byte at `rsp+0x200`) sends maker outcomes 0, 1 and 2 to `0x59033ed`,
   `0x5903477` and `0x59034f0`, and outcome 3 to `0x59035f0`, which keeps nothing:
   - outcome 1 pushes a 40-byte cancellation with code 10 (`c6 44 c8 20 0a` at `0x59034e9`);
   - outcome 2 pushes the same record with code 9 (`c6 44 c8 20 09` at `0x5903562`);
   - outcome 0 pushes a 32-byte status with tag 2 (`0x5903462`).

   All three reach `0x5903572`. That block looks up the maker's owner through `0x4dcc420` /
   `0x4da66e0` and appends the maker oid: `4e 89 3c f0 49 ff c6 4d 89 75 10` at `0x59035e5`.
   In a traced run (`self_trade`), the element is written by `0x57e9490`, the inner Vec grows in
   `0x5962380`, and its length is written at `0x59035ec`. Filled makers (status tag 0, at
   `0x590335f`) are not added.
3. **Values.** `cancel_map.tsv` has 33 Ok activations. 27 have an empty map. 6 have one owner,
   and their 7 oids are exactly the activator's own resting orders cancelled with code 9
   (self-trade). One case holds two oids in sweep order: `random_10` op 18, `A:104,111`. Every
   head is 0 or 3, and each equals the last field of the committed `reply activate ok` line.
   The owners are sorted by address and unique.

## Rust

The exchange crate already models this map: `MatchProgress::removals`
(`src/exchange/src/perp_fill_size.rs`) holds the owner and oid of every maker whose outcome is
`Capacity` (status 2), `ReduceOnly` (cancellation 10) or `SelfTrade` (cancellation 9). That is
the same three-way split as the jump table above, established there for the other placement
family. `src/exchange/tests/whole_call_115.rs` now prints it (`A:104,111`, `-` when empty) in
place of the masked field. `differences_with` swaps the target's last field for the decoded
entries of `tests/data/activate_cancel_map_115.tsv` (a byte copy of `cancel_map.tsv`, checked by
`verify.py`), but only when the target's oid and ring head equal that row. Otherwise the raw line
stays and the operation differs.

- `rust_trigger_activation_matches_target_call_for_call`: 526 of 526 operations, with no mask.
- `edited_activation_cancel_maps_are_detected`: each of 7 edits makes exactly one operation
  differ. The edits are: oid 100 to 101; a map to `-`; two oids swapped; the owner changed; a
  head 3 to 0 in the map file; an empty map given an entry; a head 3 to 0 in the vectors.
- Rust mutations (`verify.py --cargo`): with no oid kept in the map, 6 of 526 operations differ;
  with oids kept newest first, 1 of 526 differs.

## Controls (target)

- Making `inc r14` at `0x59035e9` a `nop` changes the decoded maps (`self_trade`: owner with no
  oid). `records.json` (`mutation`) lists both sets of rows.
- The interpreted lines must equal the committed `vectors.tsv` (`a0e230f7…a5e3`). Every Ok reply
  must have exactly one decoded ring.

## Limits

- The ring head is checked against the target, not computed by Rust. It follows the ring's
  insertion order, and these vectors only show 0 or 1 owner. Several owners can only appear
  through capacity or reduce-only maker outcomes (outcomes 0 and 1), and neither occurs here.
- One asset, cross margin, oracle 50000. Outcome 0 (capacity) and outcome 1 (reduce-only maker)
  are static only.
- Behavioural comparison only. No byte equivalence is claimed.

## Reproduce

```sh
P=research/work-items/RE-006-i3915-activation-cancel-map
python3 -B $P/verify.py            # decode, compare with the vectors, target mutation (~30 s)
python3 -B $P/verify.py --cargo    # + cargo test --offline --test whole_call_115 and two Rust mutations
(cd $P && sha256sum -c MANIFEST.sha256)
```

Python 3.12 with capstone; Rust from the box toolchain, offline. Nothing is executed natively and
nothing touches the network.
