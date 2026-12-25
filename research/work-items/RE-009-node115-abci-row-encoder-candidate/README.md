# RE-009 node 115 · ABCI order row encoder 0x3be5030 (partial, unmatched same-extent candidate)

Linux x86-64 hl-node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Component `action-wire`. Result:
**partial**. One compiled body has the full FDE extent of 0x3be5030 (776 bytes) and differs from it in
167 bytes outside the masked relocation fields; 544 bytes are raw-equal. It is not byte-identical. The window
is registered as a comparison (label "unmatched same-extent candidate"), not as a match.

**Update:** [RE-010-i3912-order-row-writer](../RE-010-i3912-order-row-writer/README.md) now matches this function and holds
its window. The window of this packet is withdrawn; the model and its differences stay here as a negative result.

## Observations (from the bytes, see offline.log and records.json)

* 0x3be5030 is a 776-byte FDE called from the registered action-wire `Vec::extend_desugared` 0x3d98140
  (RE-010-node115-agy-wire-signable-and-votes), which builds the ABCI order encoding row by row. It is the
  row encoder that RE-009-node115-abci-order-encoding leaves open.
* rdi is the returned `Vec<u8>`, rsi the 56-byte row. The body reads the order-type byte at +9 (2 = limit),
  computes a 4-bit order-type code (limit: table 0x0908020301 indexed by the TIF byte at +0; trigger: byte
  +8 xor 5 or 7 by the byte at +9), keeps the trigger price (+0, 0 for limit) in a stack slot, then makes
  three heap vectors (4, 8, 8 bytes: the dword at +0x20 and the u64s at +0x10 and +0x18, all big-endian), joins
  them with `<[Vec<u8>]>::concat` 0x3d9e820 and frees them, pushes one flag byte
  (byte +0x35 | byte +0x36 << 1 | code << 2 | tag at +0x24 << 6), appends the trigger price big-endian for
  trigger orders and the 16 bytes at +0x25 when the tag at +0x24 is set. The unwind path drops the three
  vectors through 0x3d102e0 (`drop_in_place::<[Vec<u8>; 3]>`).
* Calls: `concat` 0x3d9e820 (406 B), `do_reserve_and_handle` 0x43bd910 (142 B) and the drop 0x3d102e0 (69 B)
  are byte-equal in this build (records.json `callee_equal`; all three are already registered by other
  packets); jemalloc `malloc`/`sdallocx`, `RawVec::grow_one` and `handle_error` are reached through the GOT,
  `_Unwind_Resume` through the PLT.
* The differences (offline.log `--listing`): (1) node #115 loads the u64 at +0x10 right after the byte at
  +0x35, the build after the dword at +0x20; (2) node #115 branches on the cloid tag with `test bpl, 1`,
  the build with `test bpl, bpl`; (3) the build places the reserve block of the 8-byte trigger-price append
  after that of the 16-byte cloid append, node #115 before it. Difference (3) shifts the bytes between,
  which is most of the 167. One call field (do_reserve_and_handle at build offset 574) lies on bytes node
  #115 orders differently, so it is not masked and counts as differing (`unresolved` in records.json).

## Inferences

* Types (field names INFERRED from the Hyperliquid order wire format, not from a symbol): Row {order_type
  @0 (enum Limit(Limit{tif}) | Trigger(Trigger{trigger_px, is_market, tpsl}), niche in the tpsl byte +9),
  px @0x10, sz @0x18, asset u32 @0x20, cloid Option<[u8;16]> @0x24, is_buy @0x35, reduce_only @0x36}.
  Codes: tif [Alo, Ioc, Gtc, FrontendMarket, LiquidationMarket] -> [1, 3, 2, 8, 9]; trigger tp -> 4/5,
  sl -> 6/7 (market / limit).
* Owner `action-wire`: the only caller is the registered action-wire extend 0x3d98140. The owner table
  says unknown.
* The types and the `code`/`wire` helpers sit in a separate crate (harness/wire): only then does the code
  table stay unshifted (0x908020301, late `shl bl, 2`) and the zero trigger price get an explicit store, as
  in node #115. Defined next to `encode`, LLVM folds the shift into the table (0x2420080c04).

## Source and method

[harness/src/main.rs](harness/src/main.rs) has `encode`; [harness/wire/src/lib.rs](harness/wire/src/lib.rs)
has the stand-in types. Built with cargo (rustc 1.95.0, ThinLTO, overflow checks, 3 codegen units for the
binary, 1 for `wire`, tikv-jemallocator 0.6.0 from `src/` vendor paths, lockfile without registry packages).
[verify.py](verify.py) (adapted from RE-006-node115-order-rel-candidates) rebuilds it, compares the compiled
body with the FDE, resolves every relocation field in the target and records the exact differing offsets;
verification fails if those offsets change.

`has_cloid` is a `u8` and the append is `if has_cloid & 1 != 0 { v.extend(row.cloid.unwrap()) }`. That
form is the only one found with the full 776-byte extent: with `if let Some(c) = row.cloid` the build is
775 bytes and differs only in (1) and (2), but a body of another extent cannot be registered.

## Negative results (scratch builds, not logged here)

Cloid newtype, `bool` + `[u8;16]` fields, by-value row, eight other append forms, eight field-read orders,
`has_cloid` via helpers in `wire`, codegen units 1..16 for either crate: none gave `test bpl, 1` without
also adding an `and al, 0x40` to the flag byte (778 bytes).

## Unknowns

* The real type and field names; what makes node #115 truncate the cloid tag to i1 for the branch.

## Replay

On Linux x86-64 with rustc 1.95.0 from the repository root:

```sh
python3 research/work-items/RE-009-node115-abci-row-encoder-candidate/verify.py --rebuild --self-test --listing
```
