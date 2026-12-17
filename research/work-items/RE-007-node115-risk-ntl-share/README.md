# RE-007 · Clearinghouse notional share 0x44dcf80

Issue #3916, component `risk`, lane B: growing the measured denominator. Target: Linux x86-64
`artifacts/node/115/hl-node` #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual
addresses. The captured node was only read, never executed.

## Result

One previously unregistered `.text` FDE matches independently written Rust outside the recorded
relocation fields.

| FDE | Bytes | Raw equal | Relocation-field bytes | Non-relocation differences |
| --- | ---: | ---: | ---: | ---: |
| 0x44dcf80..0x44dd1a4 | 548 | 496 | 56 (14 fields) | 0 |

Before this packet no registered window overlapped this extent. Each of the 14 masked fields is
resolved to the address it selects in the target. Each built symbol binds one target address:
both uses of the clamp bound select 0x459360, and both overflow reports select GOT slot
0x64e4ea8. `verify.py` also decodes from the target the three panic locations and the five f64
constants those fields select, and checks them.

## Observations

- Arguments: out-pointer `rdi`, context pointer-to-pointer `rsi`, `u64` asset `rdx`, item
  pointer `rcx`. The context holds pointers at +0 (rows), +8 (total, `u64`), +0x18 (scale,
  `i64`) and +0x20 (accumulator, written). +0x10 is not read.
- Row `asset % 10000` of a vector of 96-byte rows (`lea rax*3; shl 5`), field +0x20.
  The bounds panic points at `l1/src/clearinghouse/oracle/oracle.rs:433:18`.
- `px` must be non-negative as `i64` (`test; js`) and `px * sz` must not overflow (`imul; jo`).
  Both branches go to one `core::option::unwrap_failed` call (0x1680c10; its message is 43 bytes)
  at `l1/src/clearinghouse/clearinghouse.rs:179:98`.
  `sz` is the `i64` at item +0x10.
- When the total is 0 the result is `None` (tag word 0). Otherwise
  `x = scale as f64 * (|ntl| as f64 / total as f64)`, with both `u64` to `f64` conversions done
  by the 0x4530000043300000 / 0x4330000000000000 pair. A non-finite `x` becomes 0.0.
  A finite `x` outside `[-2^63, 2^63]` is clamped with `maxsd`/`minsd` behind two separate
  compares. The result is converted with the saturating `as i64`.
- `v - ntl` and `acc - v` are saturating subtractions. On overflow each calls the quantity sink
  through GOT slot 0x64e4ea8 (function 0x4524e40) with kind 0 and
  `l1/src/qtys/impl_ntl.rs:70:1`.
- Output: `Some((asset, sz, v - ntl, ntl))` as five words.

## Inference

All names, the field meanings, and that the target is the body of a closure are mine. The
harness passes the context as `&mut &mut Ctx` to a plain function with the same ABI.
`quantity_alert` stands in for 0x4524e40; its body is not modelled.

Two source details are forced by the bytes and recorded as negative probes in `offline.log`:

- Literal symmetric bounds (`v < i64::MIN as f64 || v > i64::MAX as f64`) are folded by
  InstCombine into one `fabs(v) > 2^63` compare (`pand`). The target has two compares, which
  the build reproduces only when the bounds reach the clamp helper as parameters
  (`qtys/src/lib.rs`).
- An upper bound of `(i64::MAX as f64).next_down()` gives the same instruction bytes. But the
  compare and the clamp then load 0x43dfffffffffffff, while the target loads 0x43e0000000000000.
  The relocation-binding check rejects that build (one symbol selecting two target addresses).
  The committed source uses `i64::MAX as f64`.

## Unknowns

The callers of 0x44dcf80 and the meaning of the total, the scale and the accumulator are not
established. The context field at +0x10 is not read here.

## Build and check

`src/node115-risk-ntl-share`: a workspace with no external dependencies (crates `ntl_share_l1`,
`ntl_share_qtys` and the `recon` binary). It uses rustc 1.95.0, `opt-level=3`, overflow checks
and ThinLTO with default codegen units. The conversion lives in an upstream crate and is not
marked inline, so it is inlined after ThinLTO import.

```sh
P=research/work-items/RE-007-node115-risk-ntl-share
python3 $P/verify.py                 # committed bodies.bin and records.json against the target
python3 $P/verify.py --rebuild       # compile again and require identical bodies
python3 $P/verify.py --report        # every masked field and what it selects
python3 -m pytest -q tests/test_risk_ntl_share_115.py
python3 $P/register.py               # idempotent registration in research/byte-windows.json
```

The checks reject a flipped body byte, a target window shifted by one byte, and a comparison
without the relocation mask. They also reject a missing expected call slot, panic location or
constant. [offline.log](offline.log) has the commands and outputs.

## Evidence

Change types: non-ui

Proof of change: one new relocation-qualified window, 548 bytes, component `risk`. No
acceptance gate changes.
