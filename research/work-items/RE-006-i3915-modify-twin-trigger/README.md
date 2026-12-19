# RE-006 · Trigger orders through the modify twin 0x555f0d0 on the +0xb70 exchange copy

- Component ID: `orderbook` (issue 3915, behavior gate: "cancel and modify", trigger orders); the
  operation sits above the book in `exchange` (issue 3919). Task RE-006.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`,
  SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Reference commit: `origin/main @ 5de5e7f0fb` (with `602ff9ad93`, PR #12329, which adds the
  trigger vectors).
- Claim status: **observation** for the lines printed by the interpreted twin and for the jump
  controls; **inference** only for names, which are those of the two packets below.
- Scope: the trigger-order sequences of
  [`RE-006-i3915-trigger-modify`](../RE-006-i3915-trigger-modify/README.md) run through the twin
  `0x555f0d0` with its placement copy `0x5900070` (trigger arm) and cancel copy `0x58e0fa0`, on the
  `+0xb70` exchange copy of [`RE-006-i3915-modify-twin-sink`](../RE-006-i3915-modify-twin-sink/README.md).
  Excluded: the CGU-A copy `0x2c26ca0`, trailing/linked/builder orders, activation. No byte windows,
  no Rust change, no gate change.

## What runs

`verify.py` combines the two existing worlds without new modelling: the twin world (`Twin`: entry
`0x555f0d0`, cancel `0x58e0fa0`, every exchange field from `0x7c0` up placed `0xb70` higher, the
skipped bytes filled with `0xa5` and any read of them stopping, except the five None words of the
twin-sink packet) and the trigger world (`TriggerWorld`: trigger lanes, `opened`, stored-order
lines read from book `+0xe8`, stored cancel statuses). The lines are compared with the committed
vectors `src/exchange/tests/data/modify_trigger_115.tsv` (sha256 `91c4df32…1f37`), which the
original `0x555d440` / `0x58fc770` / `0x58e0280` wrote and `Exchange::modify_perp_limit` matches.

## Results

- **35 of 35 sequences print the committed lines**: 530 operations, 324 `modify` calls (210 with a
  trigger order), 693 stored-order lines, 2,612,552 interpreted instructions in 299 functions
  (`replay.log`, `records.json`).
- No function of the original side of the 76 compared pairs runs (`originals executed []`). The
  pair table (`pp.compare` of RE-006-node115-engine-copy) records `0x58fc770` -> `0x5900070` and
  `0x58e0280` -> `0x58e0fa0` as shifted copies (the placement differs at exchange displacements
  `+0x7c8`, `+0x7d0`, `+0xb9a`; the cancel at none).
- The lookup `0x58f9900` is not copied: both `0x555d66f` (in `0x555d440`) and `0x555f2ff` (in
  `0x555f0d0`) call it, and it takes the book, not the exchange. Its jumps are therefore one body.
- The consumer `0x51f9c70` reads only the five None words of the twin-sink packet (`+0x3b0`,
  `+0x478`, `+0x540`, `+0x6d0`, `+0x9f0` of the copy's own value); trigger orders add no read.

## Controls

Six probe sequences (`limit_to_trigger`, `trigger_to_trigger`, `trigger_to_limit`, `client_ids`,
`cancel`, `cap`), outcome per probe in `replay.log`:

- The two placement jumps of the trigger packet, inverted in the copy (`0x5900231` for `0x58fc931`,
  `0x59002f0` for `0x58fc9f0`; the six bytes at each equal the original's), change or stop the
  lines; inverted in the original only, all six probes stay the same (the original is not run).
- The four lookup jumps (`0x58f9f4d`, `0x58f9f71`, `0x58f9e66`, `0x58f9eb0`) change or stop at
  least one probe in the twin, as in the original.
- Fields at the original offsets (no `0xb70` shift): every probe stops (read of the skipped bytes
  at `0x5560a7f`, or an unmodelled indirect call at `0x5c8198d`).

## Limits

- Behavioural comparison only; no byte equivalence of any function is claimed.
- Same world limits as the trigger packet: one asset, cross margin, no activation, journals not
  compared beyond the consumer's five words.

## Reproduce

```sh
python3 -B research/work-items/RE-006-i3915-modify-twin-trigger/verify.py   # about 20 s plus controls
(cd research/work-items/RE-006-i3915-modify-twin-trigger && sha256sum -c MANIFEST.sha256)
```

Python 3.12 with capstone; the shared interpreter `tools/x86_115.py` decodes. Nothing is executed
natively; nothing touches the network.
