# Cost of one spot order in the token that pays for it (0x57cc7e0, 0x57cd2c0)

- Component: orderbook; dependencies: none. Issue: #3915.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `818f520aaf`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type and function names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 2 complete functions of the node (1,702 bytes, 1,548 equal without masking) equal the function that rustc 1.95.0 emits for the harness. Its source is independent code.

| Node function | Bytes | Equal without masking | Relocation fields |
| --- | ---: | ---: | ---: |
| `0x57cc7e0` | 851 | 774 | 22 |
| `0x57cd2c0` | 851 | 774 | 22 |

Both functions come from one source, `harness/exchange/src/amount.rs::spot`, and call the same copy of the error drop (0x57e1600). They are the
one-order form of the list functions 0x2c2e7e0 and 0x556d6c0 (RE-006-node115-order-cost-in-token). In the node 0x50bd800 and 0x50be510 (fill
records of spot orders) and 0x556c5e0 and 0x556c780 (order quotes) call them.

What the node code shows, in order:

- Arguments: result pointer, a u32 rate, pair number, price, size, state.
- The state holds an optional token at +0x80. Without it the result is error 0x10a.
- The price of that token comes from the map at +0x318 (ring or tree), else from 0x3c49360.
- Notional = price x size. On overflow, or above 2^63 - 2, the result is error 0x154. A second error value, 0x6d, is built before it is needed and dropped.
- The quote token of the pair (bounds-checked 32-byte row at +0x98/+0xa0, second word) goes with the notional to 0x3c49220, which gives token units.
- The units per size of the paying token (row of 0x158 bytes at +0xb0/+0xb8, part at +0x30, 0x3c4b280) multiply that amount in 128 bits. The product is
  divided by the token price and rounded up. A quotient that does not fit in 64 bits is error 0xb6.
- The result is multiplied by rate / 1e8 and rounded up. A factor above 1.01 is error 0xb6. The Ok tag is 0x1a2.

This differs from the list form in three points: the division rounds up here, there is no 1.001 margin and no added 1,000,000, and the error for a bad
conversion is 0xb6 instead of 0x154.

Inferred: all names; that the two inputs are a price and a size (their product is used as a notional); that the token is the one that pays the cost.
The error type is a stand-in with the observed size (112 bytes), alignment (16) and tags; its payloads are examples.

Build devices: a crate `l1` with 1 codegen unit, a crate `exchange`, `#[inline(never)]` on the compared function and on the stand-ins of its callees.

## What is compared

Length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node to one address per
symbol; panic locations by file, line and column. `cases.json` holds the bindings, `records.json` every field. 12 corrupted inputs are rejected, 6 kinds
of corruption do not apply.

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `core[c1f1a4ba060b9bfa]::option::unwrap_failed` | `0x1680c10` | rustc 1.95.0 _RNvNtCsgEmfK2I1SDS_4core6option13unwrap_failed (foundation) | equal body |
| `core[c1f1a4ba060b9bfa]::panicking::panic_bounds_check` | `0x1680cbf` | rustc 1.95.0 _RNvNtCsgEmfK2I1SDS_4core9panicking18panic_bounds_check (foundation) | equal body |
| `l1::spot_meta::Spec::wei_per_sz` | `0x3c4b280` | l1/spot_meta TokenSpec::wei_per_sz (0x3c4b280) (assets) | different body: 19 bytes built, 140 in the node |
| `l1::spot_meta::SpotMeta::ntl_to_wei` | `0x3c49220` | spot_meta::SpotMeta::token_scale_clamped (RE-004 i3908-b1 reconstruction; lead l1/src/spot (assets) | different body: 26 bytes built, 305 in the node |
| `l1::spot_meta::SpotMeta::reference_px` | `0x3c49360` | assets SpotMeta::usdc_wei_per_base_sz (RE-004-node115-stream-e1-orderbook-assets-logic-byt (assets) | different body: 30 bytes built, 211 in the node |
| `core::ptr::drop_in_place<l1::error::Error>` | `0x57e1600` | Action wire error_drop error drop copy (c57e1600 copy) at 0x57e1600 (action-wire) | different body: 519 bytes built, 842 in the node |
| `alloc::collections::vec_deque::VecDeque<T,A>::binary_search_by` | `0x45547e0` | alloc collection VecDeque::binary_search_by emitted for L1 map (0x45547e0) (foundation) | equal body |
| `__udivti3` | `0x63efec0` | Rust 1.95.0 compiler-builtins __udivti3 (foundation) | not compiled by this harness |
| `ceil` | `0x63f08e0` | Rust 1.95.0 _RNvNtNtNtCs7Mp4AFc2blE_17compiler_builtins4math9libm_math4ceil4ceil (foundation) | not compiled by this harness |

"different body" and "not compiled by this harness" mean that the callee is tied to the node only by its place in the caller.

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- The names are those of the harness, not of the node.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0 and the locked crates present:

```sh
python3 -B research/work-items/RE-006-i3915-spot-order-amount/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
