# RE-006 · Stored-order activation twin 0x58ef750 run whole on the +0xb70 exchange copy

- Component ID: `orderbook` (issue 3915, behavior gate: trigger orders). The twin is called by
  the `exchange` side (`0x54cfa90` at `0x54d1848`, begin_block `0x54a9c70` at `0x54b1f18`;
  issue 3919 owns that side). Task RE-006.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`,
  SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Reference commit: `origin/main @ a0165e0944`. No reference source.
- Claim status: **observation** for the lines printed by the interpreted twin, for the pair
  table and for the jump controls. **Inference** only for names, which are those of
  [`RE-006-i3915-trigger-activation`](../RE-006-i3915-trigger-activation/README.md).
- Scope: the 38 sequences (526 operations, 92 activations) of that packet, run through the copy
  `0x58ef750` of `0x58f1c20`, with stored orders created by the modify twin `0x555f0d0`
  (placement copy `0x5900070`, cancel copy `0x58e0fa0`), on the `+0xb70` exchange copy world of
  [`RE-006-i3915-modify-twin-sink`](../RE-006-i3915-modify-twin-sink/README.md). Excluded: the
  callers' choice of orders, the journal copy after activation, trailing orders (`0x58ec4f0` and
  its copy), the CGU-A copies. No byte windows, no Rust change, no gate change.

## Static (target bytes, `records.json`)

- FDEs: `0x58f1c20..0x58f40ef` and `0x58ef750..0x58f1c1f`, both 9,423 B, 1,780 instructions.
  `pp.compare` (RE-006-node115-engine-copy) classes the pair as a shifted copy: every difference
  is a call to the other side of a pair, a jump or RIP-relative operand, or an exchange
  displacement `0xb70` higher (`+0x7c8`, `+0x7d0`, `+0xb9a`). Body sha256 `600f34fe…b127`
  (original) and `65e63c69…f2d6` (copy).
- Pair closure from `0x58f1c20` plus the modify roots: 77 pairs, 67 shifted copies. The ten
  others are the known non-copies of the twin-sink packet (`0x593a7a0`/`0x593b2f0`,
  `0x5b65890`/`0x51f9c70` and eight not executed here).

## What runs

`verify.py` subclasses the twin world (`tw.Twin`) with the activation operation of
`replay_activate.ActivateWorld`, calling `0x58ef750(out, book, &{oid, user}, 0, 0, exchange,
&events)` with the same arguments as the original world. Every exchange field from `0x7c0` up is
placed `0xb70` higher; the skipped `0xb70` bytes are `0xa5` and any read of them stops the run,
except the five None words of the twin-sink packet.

## Results

- **38 of 38 sequences print the committed lines** of
  `RE-006-i3915-trigger-activation/vectors.tsv` (sha256 `a0e230f7…a5e3`, written by the original
  `0x58f1c20`): 526 operations, 92 activations (33 Ok, 24 `error 5`, 3 `error 19`, 14 price
  refusals, 18 missing), 4,522,812 interpreted instructions in 273 functions.
- No function of the original side of the 77 pairs runs (`originals executed []`), the engine
  copy `0x5909b30` runs in place of `0x5901dd0`.
- The only read of the copy's own bytes is `+0x6d0` at `0x51cee40` (one of the five None words),
  from the journal consumer of the modify twin; the activation twin adds no read.

## Controls

Seven probe sequences of the original packet (`missing`, `limit_sell_cross`, `market_sell`,
`refused_far`, `no_size_no_position`, `reduce_only`, `self_trade`), outcome per probe in
`replay.log`:

- The four named jumps (`0x58f1d8a`, `0x58f1edb`, `0x58f203b`, `0x58f2a12`) inverted at the same
  instruction of the copy (`0x58ef8ba`, `0x58efa0b`, `0x58efb6b`, `0x58f0542`; same bytes as the
  original) change the lines; inverted in the original only, all seven probes stay the same.
- Sweep: each of the 61 jumps that the original packet swept, inverted at the same instruction of
  the copy, gives exactly the original's per-probe outcome (61 of 61; rows in `records.json`).
- Fields at the original offsets (no `0xb70` shift): every probe stops.

## Correction to RE-006-i3915-trigger-activation

That packet named `0x58f2037` as the tag-2 jump. `0x58f2037` is `cmp dword [rbp], 2`; the jump
is the `jne` at `0x58f203b`. Its `inverted()` refused the address and the `except` that guarded
the run counted the refusal as a detected change, so that named control was vacuous (the sweep
did cover `0x58f203b`: it changes five probes). The packet now names `0x58f203b` and calls
`inverted()` outside the `try`. Its vectors are unchanged (`a0e230f7…a5e3`); in its
`records.json` only that address changes.

## Limits

- Behavioural comparison only; no byte equivalence of any function is claimed.
- Same world limits as the original packet: one asset, cross margin, oracle 50000, fixed
  perpetual triggers only.

## Reproduce

```sh
python3 -B research/work-items/RE-006-i3915-activation-twin/verify.py   # about 2 min with the sweep
python3 -B research/work-items/RE-006-i3915-activation-twin/verify.py --no-sweep   # lines + named controls
(cd research/work-items/RE-006-i3915-activation-twin && sha256sum -c MANIFEST.sha256)
```

Python 3.12 with capstone; the shared interpreter `tools/x86_115.py` decodes. Nothing is executed
natively; nothing touches the network.
