# RE-006: the TWAP step of both markets, four complete bodies

Linux x86-64 hl-node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static comparison only: neither the captured binary nor the crate is run. No gate change. Component orderbook. Slot consensus-evm-alt.

## Result

`verify.py` builds this crate with rustc 1.95.0 (ThinLTO, overflow checks, 16 codegen units, empty `CARGO_HOME`) twice.
Four complete .eh_frame FDEs, 6,500 bytes, equal two compiled bodies outside relocation fields: 6,184 bytes raw-equal,
0 non-relocation differences. With the #115 destinations filled in, each body is the #115 FDE exactly.

| FDE | bytes | raw-equal | market | entry helper / resolver | removal it calls | called by slice |
| --- | ---: | ---: | --- | --- | --- | --- |
| `0x5a13910` | 1,625 | 1,546 | perpetual | `0x4dc5ad0` / `0x4da6d70` | `0x5a18190` | `0x5a33760` |
| `0x5a13f70` | 1,625 | 1,546 | spot | `0x4dc2040` / `0x4da7360` | `0x5a18550` | `0x5a31640` |
| `0x5a145d0` | 1,625 | 1,546 | perpetual | `0x4dc5ad0` / `0x4da6d70` | `0x5a17dd0` | `0x5a305e0` |
| `0x5a14c30` | 1,625 | 1,546 | spot | `0x4dc2040` / `0x4da7360` | `0x5a18840` | `0x5a32be0` |

The rule itself was found by RE-006-twap-advance-115 (evaluation of these bodies). That packet has no Rust source, and
RE-006-node115-twap-advance-source is a typed model without a machine code comparison. This packet adds source that compiles to the bodies.

## What the source shape shows

- `entry(user).or_default().get_mut(&id)`: a step for an unknown user adds an empty row and then finds no TWAP.
- The due moment plus 30 s and the later catch-up are the same out-of-line addition, `checked_add_signed(nanoseconds(..))` with
  `NaiveDateTime::MAX` as the fallback. The node keeps its result in memory, so the function belongs to an upstream crate and is
  not `#[inline]`; with `#[inline]` the body differs.
- A value is replaced by zero when it is negative or not finite at four places: the seconds since the due moment, that divided by 30
  (before `ceil`), the steps times 30, and the duration divided by 60. The rounded step count itself is not checked again.
- The step limit is `clamp(0, 2^64) as u64`, then a saturating `2 n + 1`. With `min` in place of `clamp` the body differs.
- The block time is copied to a local before the comparison `due < now`. Comparing the field in place swaps the operands of one compare.

## Inference and unknowns

- All names are ours. The unnamed fields of a running TWAP and the variants of the status other than its third are not identified here.
- The removals are stand-ins; `0x5a18190` and its copies are rebuilt in RE-006-node115-twap-removal-event. Of the other callees only
  position and destination are checked. `duration_from_seconds` and `L1Map` come from earlier reconstructions of `base`.
- Units: with 6 or 8 codegen units 31 bytes differ, with 4 or fewer helpers are inlined and the size changes.

## Reproduce

    python3 -B research/work-items/RE-006-node115-twap-step-bodies-5a13910/verify.py
    python3 -B research/work-items/RE-006-node115-twap-step-bodies-5a13910/verify.py --self-test

Tests: `tests/test_twap_step_bodies_115.py`. The crate is MIT; chrono and num-traits keep their own terms.
