# RE-007: node #115 deficit collection consume 0x442db80 (relocation-qualified, rayon dependency)

- Component ID: `risk` (task RE-007, acceptance issue #3916); `dependency: vendored-crates` (rayon 1.10.0
  `FlatMapIterFolder::consume` instantiated for a risk closure), not first-party risk credit.
- Target: Linux x86-64 `hl-node` #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Window: complete `.eh_frame` FDE `0x442db80..0x442dc10` (144 B), newly registered (`register.py` refuses
  overlaps).
- Crate: [`src/node115-risk-deficit-consume`](../../../src/node115-risk-deficit-consume/) (MIT), same toolchain,
  lock and pipeline as [RE-007-node115-risk-deficit-collect](../RE-007-node115-risk-deficit-collect/README.md),
  plus module `extra` (a device, see below).

## Result (from `offline.log`)

| Window | Function | Bytes | Raw-equal | Relocation fields | Non-relocation differences |
| --- | --- | ---: | ---: | ---: | ---: |
| `0x442db80` | rayon `FlatMapIterFolder<ListVecFolder<Deficit>, F>::consume` | 144 | 128 | 4 (16 B) | 0 |

The masked fields resolve to `0x3beb390` (`UserState::margin_deficits`, registered risk window), `0x35c3200`
(`ListVecFolder<Deficit>::consume_iter`, registered by the collect packet), `_rjem_sdallocx` (GOT `0x64df4a0`)
and `_Unwind_Resume`. `verify.py` rejects a flipped non-relocation byte, a one-byte-shifted target window and
the unmasked compare; `verify.py --rebuild` reproduces the committed body.

## Device and limits

- `0x3beb390` has three direct callers in #115 (`0x3914420`, `0x442db80`, `0x4473d10`; `callers.py`). With
  only the pipeline as caller, rustc inlines `margin_deficits` and this `consume` into the producer's
  `fold_with` (collect crate). Module `extra` adds two out-of-line callers of `margin_deficits` so it stays out
  of line; their bodies are not compared and stand in for the unknown real callers.
- With this device the crate's own `consume_iter` instance differs from `0x35c3200` (it is credited from the
  collect crate instead), so the two windows come from two committed crates. A single source that reproduces
  both is not found yet.
- Observed: `rsi` = item word 2 (state), `rdx` = item word 1 (user), `cl`/`r8b` = bytes +0/+1 behind closure
  word 0, `r9` = closure word 1, stack = closure word 2. Names, the map type and `Params` are inferred.

## Reproduce

```sh
python3 research/work-items/RE-007-node115-risk-deficit-consume/verify.py --report
python3 research/work-items/RE-007-node115-risk-deficit-consume/verify.py --rebuild   # needs rustc 1.95.0
python3 -m unittest tests/test_risk_deficit_consume_115.py
```
