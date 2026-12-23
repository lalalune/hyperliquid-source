# RE-006 node #115: timed spot order placement 0x55f8b70, 0x55f9290, 0x2c6b3b0 (partial, unequal extent)

Status: **partial**. The rebuild has the same instruction sequence and the same 0x248-byte frame as #115 but differs
in register allocation and is 1,799 bytes against 1,813. The windows are registered as
`comparison_mode: "extent-mismatch"` and get no aligned-byte credit.

## Target

| Start | Bytes | Exchange copy | Compiled body |
|---|---:|---|---|
| 0x55f8b70 | 1,813 | ExL (fields from +0x16d0) | `plc_a::ob_timed_t55f8b70` |
| 0x55f9290 | 1,813 | ExM (fields from +0xb60) | `plc_b::ob_timed_t55f9290` |
| 0x2c6b3b0 | 1,813 | ExM layout, central copy | `plc_b::ob_timed_t55f9290` |

Observations from the disassembly (not from execution):

- 0x55f9290 and 0x2c6b3b0 have identical code apart from displacements. 0x55f8b70 differs from them only in
  exchange field offsets.
- The owner table (RE-001-node115-function-owners) leads all three to `exchange`. Issue #3915 lists them under the
  order book remaining work (`impl_trading.rs:401`). They are registered as `exchange`.
- The function is an inlined timing wrapper: `one_in(50)` through the GOT, `Instant::now` when sampled, the
  placement body, then `Instant::now` and the `Timespec::sub_timespec` call (0x5c84210) at the end. No
  `mov rax, rdi` comes before `ret`, so the wrapper was internal after LTO. A private generic function in the same
  module reproduces this.
- The placement body counts a placement at exchange +0x16d0 (saturating) and builds the `Src::Place` value. It
  tests the listed-asset set (VecDeque or B-tree, niche 0x7ffffffffffffffe) or `meta[asset].quote != 0`. It then
  calls `place` (0x5af0760), or produces `L1Err::NotListed(asset)` (tag 0x66) and drops the source. On `Ok`
  (tag 0x1a2) it counts an acceptance at +0x16d8. When an observer is present, it computes the notional
  (`checked_mul`, below `i64::MAX`, /1e8) and reads the best bid and offer of the book (0x50eb1a0). It then calls
  observer slot +0x28 with the user, flag, notional, slippage against the midpoint (computed without branches) and
  the time. On `Err` it calls slot +0x30.

## Source facts that change the code

1. The midpoint goes in its own module: `(b & a).wrapping_add((b ^ a) >> 1)` inside `zip`/`and_then`,
   `NonZeroU64::new`. Every other spelling tried gives branches; #115 uses selects.
2. The result type is `Result<Resp, L1Err>` with a non-unit `Ok` payload. Its drop is the out-of-line
   0x562af90.
3. `let r;` is initialized later in both arms, and the source is dropped explicitly in the `NotListed` arm.
4. The quote snapshot is a temporary of the midpoint statement:
   `let mid = quote::mid(&callee::bbo(..));`. With a named `q`, its slot stays live and the user copy for the
   observer call gets its own slot (frame 0x268). With the temporary, the frame is 0x248, as in #115.

## Remaining difference (inference)

With registers masked, 327 of the 353 target instructions line up; with exact operands, 303 (`offline.log`,
`compiled.json`). The differences are:

- #115 keeps the return pointer in `rbx` across `one_in` and spills it afterwards (11 bytes). The build spills
  `rdi` at entry (5 bytes).
- The callee-saved registers are permuted (asset: #115 `rbp`, build `r12`). `lea rcx,[rbp*8]; add rcx,rbp`
  (11 bytes) against `lea rcx,[r12+r12*8]` (4 bytes). With the entry spill, this is 13 of the 14-byte gap.
- Reloads are placed differently in the `NotListed` drop and at the end.

Other spellings of the wrapper and the arms were tried in scratch builds and gave the same code. They are not
logged and are not evidence. The cause of the allocation difference is not known. Candidates are the
codegen-unit split (RE-012 cgusim) or the true callee signatures.

## Reproduce

    python3 research/work-items/RE-006-node115-orderbook-p03-timed-spot-place-55f8b70/record.py --out "$TMPDIR/pk"

Without `--write`, the script checks that `bodies.bin` and `compiled.json` are reproduced byte for byte.
`offline.log` holds the commands and outputs. Test: `tests/test_orderbook_p03_timed_spot_place_55f8b70_115.py`.
