# RE-006 node #115: timed perp order placement, ExM twins 0x2c6a640 / 0x55f7090 (equal extent)

Task: exchange issue #3919, priority 2 (multi-copy sweep of unmatched `exchange` FDEs).
Target: `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Status: **equal extent, not raw-equal**, for both FDE bodies. One build (1,834 B, frame `sub rsp, 0x268`) is
compared against each twin: 337 of 342 instructions equal in place, 35 PC-relative relocations masked, 116
non-relocation bytes differ, all at `+0x10f..+0x27b`. These are the same two scheduled load/store pairs left in the
ExL copy 0x55f7e00 (`RE-006-node115-orderbook-p03-timed-perp-place-55f7e00-v3`); nothing new is resolved there.

## Observations (#115 disassembly)

- 0x2c6a640 and 0x55f7090 are complete `.eh_frame` FDEs of 1,834 B, the same length as 0x55f7e00. Aligned
  instruction by instruction against 0x55f7e00 (342 instructions each), they differ only in
  - branch/call targets (`place_perp` is 0x2c3a010 / 0x5593810 instead of 0x5591630, plus relocated helpers), and
  - exchange field displacements: `+0xb60/+0xb68` (tried/placed counters), `+0x7d0` (perps length),
    `+0x4278/+0x4280` (listener) instead of `+0x16d0/+0x16d8`, `+0x1340`, `+0x4de8/+0x4df0`.
- The displacement shift is 0xb70 for every field after `meta`, the same ExM/ExL split used by the timed spot
  triplet (`RE-006-node115-orderbook-p03-timed-spot-place-aligned`, 0x2c6b3b0/0x55f9290 ExM, 0x55f8b70 ExL).
  Both twins are therefore the ExM instantiation of the same function.

## Build

`timed.rs` is the v3 source with only the header comment changed. It is compiled without `--cfg exl`, so
`NPAD = 0` and the `Exchange` field offsets are the ExM ones (HP0..HP4 constants). The two windows share the
single body in `bodies.bin` (offset 0).

## Controls (offline.log)

| body | vs 0x2c6a640 | vs 0x55f7090 | vs 0x55f7e00 |
|---|---:|---:|---:|
| this ExM build | 116 | 116 | |
| v3 ExL build | 136 | 136 | 116 |

The 20 extra bytes of the ExL body against the ExM twins are the displacement fields listed above, so each
layout binds only to its own copies.

## Reproduce

    python3 research/work-items/RE-006-node115-orderbook-p03-timed-perp-place-exm/record.py --out work/perpexm

Without `--write` the script checks that `bodies.bin` and `records.json` are reproduced byte for byte. Plain
`rustc` 1.95.0, no Cargo graph, no `--extern`, no registry dependency; two `env -i` runs with an empty
`CARGO_HOME` gave the same digests (`offline.log`). Test: `tests/test_orderbook_p03_timed_perp_place_exm_115.py`
(registry binding, layout control, single-bit corruption controls on target and source bytes, frame immediate).

`timed.rs` uses `unsafe` only for the FFI stand-in declarations, the allocator shim and one `u64 -> NonZeroU64`
transmute, as in v3; nothing built is run.

## Unknowns

Names, types, and callee semantics are inferred placeholders. The dead `place_perp` stack parameter count (one or
two 8-byte slots) and the two residual scheduling differences remain open.
