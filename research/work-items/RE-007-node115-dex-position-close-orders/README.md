# RE-007 #3920 · Collector of the orders that close a user's positions

Component `dex-registry`, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Question: which source gives `0x5b845f0` and its copy `0x5b90e10`? Neither had a comparison window.

| FDE | Caller | Bytes | Raw-equal | Outside fields |
|---|---|---:|---:|---:|
| `0x5b845f0..0x5b8484b` | `0x54d57b0` at `0x54da165` | 603 | 579 | 575/575 |
| `0x5b90e10..0x5b9106b` | `0x54cfa90` at `0x54d44ab` | 603 | 579 | 575/575 |

## Findings

- Both are `Vec<Order>::from_iter` of `alloc` in Rust 1.95.0. The iterator is passed by pointer: 72 bytes for the walk over a small
  or large position map, then the two references of the closure (slippage and market data).
- Each step is a call of `find_map`, `0x543e990`. That function was matched before in
  [the risk packet](../RE-007-i3916-risk-liquidation-find-map-wave6/). It skips positions of size zero and gives price, asset, size
  and side. This packet uses its source, so both callees are compared here, too.
- An order has 32 bytes; the side at `+0x18` is 2 when there is none. The first vector has room for four.
- The order passes one more adapter that returns it unchanged. Without it (`filter_map` only) LLVM copies the order in one piece and
  the body has 430 bytes with two codegen units (426 with one). With it the 24 bytes, the side and the seven bytes behind it are
  copied apart, as in the node. Only `map` gives the 603 bytes: an idle `inspect` gives 430, `filter` 426 and `take_while` 623 in the
  same place. What the original closure is called, or whether it is written as `map`, is not known.

## Build devices, not claims about the node

- Two codegen units; with one the collector has 599 bytes, with 3, 4 or 16 it has 1,854 or more.
  The collectors, the closure and `find_map` share one; their callers are in the other, next to `company`, which only
  adds size. The node shows the same split: one caller, yet not inlined, and the result pointer is returned in RAX.
- `first` takes the address of `find_map`, so that it stays a function. `grow` makes the growth step serve three layouts.
- `jem.rs` is the allocator stand-in of the [small containers packet](../RE-007-node115-dex-registry-small-containers/).
  Its size rule is adapted from [tikv-jemallocator](https://github.com/tikv/jemallocator) 0.6.0, MIT OR Apache-2.0
  ([license](../../../src/node115-risk-spot-keyed-refresh/vendor/tikv-jemallocator-0.6.0/LICENSE-MIT)).

## Evidence

- Change types: non-ui
- Test results: [Offline log](offline.log), rustc 1.95.0 for x86_64-unknown-linux-gnu. The behaviour tests cover both map forms, zero
  sizes, the most negative size and more rows than the first allocation.
- Proof of change: [census.json](census.json) has every operand with its target. Before: no window. After: equal length and no
  difference outside relocation fields. Each single-bit change outside the fields is rejected, for both copies.
- Runtime logs: [offline.log](offline.log). Static comparison and reconstructed Rust only. The node was not run.

```sh
python3 -B research/work-items/RE-007-node115-dex-position-close-orders/verify.py
python3 -B research/work-items/RE-007-node115-dex-position-close-orders/verify.py --check
```

The first command builds twice, runs the tests, compares both functions and requires `bodies.bin` and `census.json` to be
reproduced. The second one compares the saved bodies without a build.

## Limits

- Operands: `find_map` is equal outside its own fields. The growth step is `RawVecInner::reserve::do_reserve_and_handle` in both, but its body in
  this build has 117 bytes, because the smallest capacity (four) is a constant here; `0x5963a10` has 142. The unspecialized function that
  the [market rows build](../RE-008-node115-dex-market-rows-collect/) makes has 142 bytes and equals `0x5963a10` outside its fields. The three GOT slots lead to
  `_rjem_malloc`, `handle_error` and `_rjem_sdallocx` in the node.
- The component follows the [owner table](../RE-001-node115-function-owners/), a lead because of the only callers. The code is library
  code (`alloc`), registered as such. Ownership is not proved.
- Names and unread fields are inferred. No gate changes.
