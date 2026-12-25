# RE-008 #3926: can a stored node #115 position carry leverage 0?

- Component ID: `abci` (task RE-008, acceptance issue #3926)
- Target release and full SHA-256: Linux x86-64 `hl-node` #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source commit / reference commit: repository base `5198edd896`; no upstream source used
- Claim status: call edges, relocations, branch bytes and the replayed results are
  observations. The names `Leverage`, `Cross` and `Isolated` come from
  [RE-008-position-l-field-115](../RE-008-position-l-field-115/). The reader layouts
  used to start the replay are inferences, listed under Evidence.
- Scope included: the position field `l` decoders `0x17b62b0` (MessagePack) and
  `0x420aa40` (JSON), their variant bodies `0x17e4bb0`, `0x1a0ea30` and `0x3fa6100`,
  and the integer readers `0x34861d0` and `0x3ef32a0`.
- Scope excluded: the rest of the position decoder, non-integer markers, the JSON array
  form of `I`, error text formatting after the error constructor is entered, and any
  writer of the leverage word that is not a decoder.

## Why

[RE-010-i3919-rest-risk-zero-leverage-115](../RE-010-i3919-rest-risk-zero-leverage-115/)
showed that `0x4483bb0` divides by the leverage word with no zero test and left open
whether a stored position can hold 0.
[RE-008-position-l-field-115](../RE-008-position-l-field-115/) typed the payload of
`l` as `u32` from the writers. The decoders were not read.
[RE-007-i3916-risk-initial-shortfall](../RE-007-i3916-risk-initial-shortfall/) uses
`NonZeroU32` there as an inference from a division. The readers themselves are known
from field `M` ([RE-008-position-m-zero-115](../RE-008-position-m-zero-115/),
[RE-008-position-json-m-115](../RE-008-position-json-m-115/)). New here: the edges
from the `l` decoders to those readers, and the replay.

**Result: no. Both decoders read the leverage as a nonzero u32 and refuse 0.**

## Reproduce

From the repository root, Python 3.12.3. No process is started from the target;
`tools/x86_115.py` interprets its bytes.

```
p=research/work-items/RE-008-i3926-position-leverage-nonzero-115
python3 -B $p/verify.py | diff $p/offline.log -
(cd $p && sha256sum -c MANIFEST.sha256)
```

`--save` rewrites `offline.log` and `records.json`. One run takes about 25 s.

## Evidence

All addresses are ELF virtual addresses.

- **MessagePack.** `0x17b62b0` reads a one-entry map and calls `0x25d1a00`, which
  selects `0x17e4bb0` (`C`) or `0x1a0ea30` (`I`). Both read the integer through slot
  `0x64e25d8`, relocated to `0x34861d0`: `0x17e4cdd`, and `0x1a0f37b`, `0x1a0fb5e`.
- **JSON.** `0x420aa40` calls `0x3ef32a0` at `0x420ab48` for `C`. The struct visitor
  `0x3fa6100` calls it at `0x3fa6292` and `0x3fa659d` for `I`.
- **Refusal.** Each refusal enters an error constructor (`0x3046740` for MessagePack,
  `0x5c54bd0` or `0x5c54c30` for JSON) with the found value and the expected-value
  vtable `0x646c050`. Its entry at `+0x18` is relocated to `0x38dbaa0`, which writes
  the 13 bytes at `0x9451ad`: `a nonzero u32`.
- **Replay.** 272 inputs: 18 values from 0 to 2^64-1 in every MessagePack integer
  marker that can hold them, in decimal JSON, in both variants and with short and long
  `I` keys, plus -1 and the MessagePack array form of `I`. The 230 inputs in
  1..=2^32-1 are accepted and the stored tag, leverage and `raw_usd` equal the input.
  The other 42 are refused through `0x646c050` with the input as the found value.
  Zero is refused in all 22 of its forms.
- **Controls.** Inverting each of seven conditional jumps (six range tests in
  `0x34861d0`, one in `0x3ef32a0`) changes between 15 and 54 rows.
- **Inferred start state.** MessagePack reader: cursor at `+0x10`, bytes left at
  `+0x18`, marker byte 1 at `+0x20` meaning none cached, depth budget 1024 at `+0x22`.
  JSON reader: scratch vector at `+0`, slice at `+0x18`, length `+0x20`, index `+0x28`,
  depth budget 128 at `+0x49`. Only the three error constructors are intercepted.
  Every instruction executed is the target's, and no allocation is reached.

## Implementation and comparison

No Rust change. No Rust decoder of the stored position `l` field was found: the
`Leverage` types in `src/node115-risk-leverage-default`, `src/node115-risk-position-readers`,
`src/info-api` and `src/hl-node/src/clearinghouse_state.rs` are layout stand-ins or
response writers. So there is nothing to compare. A future one must use `NonZeroU32` for the leverage in
both variants and refuse 0 with `invalid value: integer 0, expected a nonzero u32`
(the message text after the constructor is entered is not replayed here).

## Results and limitations

- 272 vectors, 230 accepted, 42 refused, 7 of 7 mutations detected (`records.json`).
- With [RE-007-node115-update-leverage-margin-gate](../RE-007-node115-update-leverage-margin-gate/)
  (wire leverage is a nonzero u32) and
  [RE-007-node115-margin-table-registration](../RE-007-node115-margin-table-registration/)
  (tier leverage is a nonzero byte), no decoder found so far gives a position a zero
  leverage. The zero-divisor faults replayed in RE-010-i3919-rest-risk-zero-leverage-115
  are therefore not reachable from decoded state on these paths.
- Not shown: that no other code writes the leverage word. A census of writers of
  position `+4` is still missing.
- No progress gate is requested.
- Next question: which functions store to position `+4`, and does each take its value
  from one of these decoders, the wire action or `0x420adb0`?
