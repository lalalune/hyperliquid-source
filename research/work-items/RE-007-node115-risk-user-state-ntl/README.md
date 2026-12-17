# RE-007: does the node #115 user-state net notional reader rebuild from independent Rust?

- Component ID: `risk` (task RE-007, acceptance issue #3916)
- Target release and full SHA-256: Linux x86-64 `hl-node` #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source commit / reference commit: none; no upstream source was used
- Claim status: observation (bytes, offsets, call targets, panic locations);
  inference (names, meaning of `mode` and `option`)
- Scope included: the complete FDE `0x3beb700..0x3beb972` (626 B)
- Scope excluded: the routines behind GOT slots `0x64e6d20` and `0x64e95d8`,
  the ring search `0x455cb20`, all callers

## Reproduce

Linux x86-64, repository root, no network. The captured node is never run.

```
python3 research/work-items/RE-007-node115-risk-user-state-ntl/verify.py
python3 research/work-items/RE-007-node115-risk-user-state-ntl/verify.py --rebuild --report
python3 -m pytest -q tests/test_risk_user_state_ntl_115.py
```

`--rebuild` needs `rustc 1.95.0 (59807616e 2026-04-14)`; the recipe is one
unlinked PIE object (`records.json` `flags`). `comparison.txt` is the saved
output of the second command.

## Evidence

Addresses are virtual addresses in `.text`; the window is the complete
`.eh_frame` FDE. Arguments: `rdi` user state, `rsi:rdx` an optional asset
(tag 1 = present), `cl` and `r8b` two bytes passed through, `r9` the row
vector, and one stack argument (an owner pointer) passed through.

- No asset: calls GOT `0x64e6d20` with
  `(out, state, 0, mode, option, rows, owner)` and uses `out[0]` (signed) and
  `out[1]` (unsigned).
- Asset present: looks the asset up in the map at `state + 0` (B-tree with
  64-byte values searched inline, or a ring searched by `0x455cb20`). No
  record returns 0. Otherwise it copies the 64-byte record, reads the signed
  row field `rows[asset % 10000] + 0x20` (bounds-check `Location`
  `0x6476558`, `l1/src/clearinghouse/oracle/oracle.rs:433:18`) and calls GOT
  `0x64e95d8` with `(out, &copy, factor, mode, option, owner)`. A zero tag
  byte in `out` panics with "internal error: entered unreachable code"
  (`Location` `0x6476570`, `l1/src/clearinghouse/user_state.rs:89:60`). It
  uses `out + 8` (signed) and `out + 0x28` (unsigned).
- Both paths end in the same code: the unsigned word is converted with a
  checked `u64 -> i64` conversion (`l1/src/qtys/mod.rs:847`) and subtracted
  from the signed word; on overflow the reporter behind GOT `0x64e4ea8` is
  called (`l1/src/qtys/impl_ntl.rs:70`) and the saturated value is returned.

The only direct caller found is none (`e8`/`e9` scan); `0x3beb980` is the
other user of GOT `0x64e95d8`.

## Implementation and comparison

Rust: `src/node115-risk-user-state-ntl/main.rs`, no dependencies,
`#![forbid(unsafe_code)]`.

| Window | Bytes | Raw-equal | Relocation fields | Other differences |
|---|---:|---:|---:|---:|
| `0x3beb700` `user_state_net_ntl` | 626 | 571 | 14 | 0 |

Every differing byte is in a PC32, PLT32 or GOTPCREL field; each built symbol
resolves to one node #115 address. Three negative controls are rejected.

Source-shape findings (negative results kept):

- The 64-byte record copy appears only when the callee placeholder treats its
  by-value record as writable. With a read-only placeholder rustc passes the
  map slot directly (579 B).
- Early `return 0` forms give 634 to 649 B with a different block order; the
  matching form builds an `Option<(ntl, debit)>` and subtracts once.
- Taking `&asset` in the function body keeps an extra stack slot (frame
  `0x98` against the target's `0x88`); the key must be a temporary of an
  inlined accessor.
- The record must be copied before the row lookup.

## Results and limitations

`records.json` `summary`: 1 of 1 window relocation-qualified, 0 raw-equal,
626 target bytes, 571 raw-equal bytes, 0 non-relocation differences.

- Both summary routines are placeholders; the layout of their results is
  known only for the words read here.
- What the two byte arguments select and the scale of `Ntl` are not
  established.
- `0x455cb20` is a separately registered `foundation` window.
- No gate is requested. `identity` for `risk` stays open.

Next question: `0x3beb980` (994 B) is the other caller of the per-position
summary; does it iterate all positions with the same row factor?
