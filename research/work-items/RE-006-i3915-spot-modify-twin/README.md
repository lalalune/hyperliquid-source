# RE-006 · Spot arm of the modify twin 0x555f0d0 on the +0xb70 exchange copy

- Component ID: `orderbook` (issue 3915, behavior gate: "cancel and modify"). Task RE-006.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`,
  SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Reference commit: `origin/main @ 105f691f6e`.
- Claim status: **observation** for the lines printed by the interpreted twin and for the reads of
  the skipped bytes; **inference** for the names (copy exchange, None niche).
- Scope: arm Y of the twin `0x555f0d0` (7,297 B), run whole on the `+0xb70` exchange copy with
  the 32 sequences of [`RE-006-i3915-spot-modify-whole-call`](../RE-006-i3915-spot-modify-whole-call/README.md).
  Excluded: the CGU-A copy `0x2c26ca0`; what the copy keeps in the skipped bytes beyond the five
  None words. No Rust change, no gate change.

[`RE-006-i3915-modify-twin-sink`](../RE-006-i3915-modify-twin-sink/README.md) ran arm X of the twin.
This packet runs arm Y.

## What runs

`verify.py` uses the world of the spot modify packet (`replay_spot_modify.py`, which now takes
the entry from the class attribute `MODIFY` and places `+0x3ad8` and `+0x4220` through
`World.field`). For the twin, every exchange field from `0x7c0` up moves by `+0xb70`:

| Field | Original | Twin |
|---|---|---|
| spot books `Vec` | `+0x3ad8` | `+0x4648` |
| band f64 | `+0x4220` | `+0x4d90` |
| perpetual clearinghouse, fee tracker, open-order counts | `+0x7c0`, `+0x7d8`, `+0x968` | `+0x1330`, `+0x1348`, `+0x14d8` |

The spot fields below `0x7c0` are shared and stay in place: spot clearinghouse `+0x80` (with
the max-supply map at its `+0x510`), pairs `+0x90`, tokens `+0xa8`, halts `+0x378`, users
`+0x3f0`. Direct `place` operations use the copy wrapper `0x58fabd0` (engine `0x590da50`), as
`RE-010-node115-spot-whole-call` did. The skipped bytes `+0x7c0..+0x1330` are filled with `0xa5`
and any read stops the run, except the five words `+0x3b0 +0x478 +0x540 +0x6d0 +0x9f0` of the
copy, set to `0x8000000000000000` as in the arm X packet.

## Result

**All 32 sequences (435 operations, 211 `modify` calls) print the committed lines**
(`spot_modify_call_115.tsv`, sha256 `38329f94…f90b5`). 2,467,070 instructions in 253 functions
(`replay.log`). None of the original arm Y callees is executed: `0x58e1f40`, `0x5af0be0`,
`0x5591ce0`, `0x5af3990`, `0x58fe4d0`, `0x5905cf0`, `0x5af06d0` and `0x593cad0`. Each twin callee is
executed: removal `0x58e1400`, placement `0x5af0760 -> 0x558bb80 -> 0x5af2180 -> 0x58fabd0 ->
0x590da50`, refetch `0x5af0640`. `verify.py` checks both lists.

Reads of the skipped bytes (all 8-byte reads of the None words; `records.json`):

| Reader | Function | Copy field |
|---|---|---|
| `0x51fa839` | `0x51fa7a0` | `+0x478` |
| `0x51fa84d` | `0x51fa7a0` | `+0x3b0` |
| `0x51fa921` | `0x51fa7a0` | `+0x540` |
| `0x51cee40` | `0x51cee20` | `+0x6d0` |

`0x51fa7a0` is called by the twin journal consumer `0x593be40` at `0x593c914`. At the same
offset (`0x593d5a4`) the original consumer `0x593cad0` calls `0x5b65c60` instead. So arm Y has
its own sink, distinct from the arm X sink `0x51f9c70`, and it reads three of the same five words.
Word `+0x9f0` is not read on this arm.

## Controls

- Unshifted world: the twin run on the original's world (fields at the original offsets) stops
  in `replace` (unmodelled indirect call at `0x5c8198d`).
- Each read word set to 0 instead of the None niche, over `always`, `alo_cross` and `partial`:
  - `+0x3b0` = 0 stops in `always` (read of copy `+0x1328` at `0x51fb0d3`).
  - `+0x478` = 0 stops in `always` (read at `0x51fab42`).
  - `+0x540` = 0 stops all three (read at `0x51fa967`).
  - `+0x6d0` = 0 stops all three (indirect call at `0x5c842ed`).
  - So each word is read as an `Option` whose `None` skips work. The world does not model what
    `Some` leads to.
- The three named jumps of the original packet, moved by `+0x1c90` and checked to have the same
  opcode, change the lines when inverted:
  - `0x555f130` changes `replace` (`+0x42ac` gate);
  - `0x55602c7` changes `always` (tag 2 skips the removal);
  - `0x55604f7` stops `alo_cross` (placement success).

## Limits

- The value the copy keeps in `+0x7c0..+0x1330` is not established. Only the None niche of the
  words read here is shown to reproduce the original's lines.
- This is behavioural only. No byte equivalence is claimed.

## Reproduce

```sh
P=research/work-items/RE-006-i3915-spot-modify-twin
python3 -B $P/verify.py            # 32 sequences + controls; records must not drift (~1 min)
python3 -B $P/verify.py --save     # rewrite records.json, replay.log
(cd $P && sha256sum -c MANIFEST.sha256)
```

Next question: what the copy exchange keeps in `+0x7c0..+0x1330` (writer of the five words), or
run the CGU-A copy `0x2c26ca0` on both arms.
