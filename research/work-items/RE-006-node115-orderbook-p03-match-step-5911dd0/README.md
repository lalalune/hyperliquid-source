RE-006 #3915 · Per-maker match step pair 0x5911dd0 / 0x5912740 (partial)
=======================================================================

Orderbook. Static Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF VAs, exclusive ends.
**Partial: neither function is reproduced.** Both windows are unmatched same-extent candidates with unequal lengths.

Reproduce (rustc 1.95.0 with an offline cargo registry holding tikv-jemallocator 0.6.0, Python 3 with capstone and
pyelftools, target materialised):

    p=research/work-items/RE-006-node115-orderbook-p03-match-step-5911dd0
    (cd "$p" && sha256sum -c MANIFEST.sha256)
    python3 "$p/record.py" --out "$TMPDIR/ms"              checks bodies.bin and compiled.json
    python3 "$p/record.py" --out "$TMPDIR/ms" --variants   negative results
    python3 tools/run_tests.py --only tests/test_orderbook_p03_match_step_5911dd0_115.py

[offline.log](offline.log) holds the raw output behind every number below. Nothing built or captured is run.

Observations (from the #115 disassembly)
----------------------------------------

The FDEs [0x5911dd0,0x591273f) and [0x5912740,0x59130af) have 445 instructions each and are the same code except
for the exchange fields, which sit 0xb70 bytes lower in the first copy (dex table +0x7c8 / +0x1338, fee state
+0x7d8 / +0x1348, flag byte +0xb9a / +0x170a), and branch and rip displacements. This is the per-maker step that
RE-006-node115-whole-match-call runs inside 0x5901dd0 / 0x5909b30 and that `src/node115-orderbook/src/matching.rs`
models (self-trade, reduce-only, maker and taker size limits).

Arguments: RDI the 0x2a8-byte result, RSI the asset, RDX the resting order, RCX the exchange, R8 the taker, R9 the
remaining size. In order:

1. Dex entry (0x510 bytes) at asset / 10,000 through `Result::unwrap` of an error tagged 0x156; the error built for
   `ok_or` is dropped with 0x44e0810 after each lookup (four times; one bounds check).
2. The result is set up in a stack slot: status byte +0x2a0 = 3 (none), word +0x278 = 0x800000000000001b (Ok niche
   of a 32-byte error enum with a String variant), +0x298 = remaining, +0 = 2 (no fill). Every exit copies it out
   with one 0x2a8-byte memcpy.
3. Remaining 0: return. Same 20-byte user (taker +0x60, resting +0xf8): status 2. Both users accepted by GOT 0x421a520:
   status 2.
4. Resting reduce-only (+0xc0): position from GOT 0x44895f0 (dex, a copy of the user, asset). Zero, or
   `(position <= 0) xor taker side`: force the LazyLock at 0x64f01c0 (not read) and status 1. Otherwise the size is
   min(resting size +0xe0, |position|), status 1 when that is below the remaining size and |position| below the
   resting size. Size 0: return.
5. Size = min(available, remaining). Maker quote: fee request {builder Option (resting +0x78, None when the word is
   0x8000000000000000), asset, &fee state, user, flag byte, false, opposite side} to GOT 0x4487fa0, then GOT 0x447fe90
   (dex, asset, &user, side, px = taker +0x50, function pointer, 0, fee in xmm0) returns two words. First below the
   size: status 0 and size = it; 0: return.
6. Taker quote the same way with taker +0x10, true and the taker side. First word below the size: error word
   0x8000000000000003 when the second word is also below the size, else 0x8000000000000004; +0x298 and the size take
   the first word; 0: return.
7. Two 0x120-byte records from one closure body (0x50bdcd0, side flag 0 then 1). The closure captures by reference
   the (buyer, seller) user pair, dex, asset, resting order, taker +0x48, px, size, exchange, taker +0x58, taker
   +0x00 (16 B), taker +0x75 (17 B) and taker +0x10. The pair is (resting, taker) when the taker side byte is set.
8. Notional = px * size, checked and below i64::MAX, else drop the records (0x5b118c0) and `Option::unwrap` panic.
   The 0x278-byte record is {records, px, asset, size, notional, 0, clock (exchange +0x60, 12 B), taker side}.
9. GOT 0x4486790 (dex, &record) returns two bools. Both true: the record becomes the result fill. Otherwise the
   record is dropped and, ordered by side, the maker flag false gives status 0, else the taker flag false gives
   error word 0x8000000000000003 and +0x298 = 0.

Interpretation
--------------

[harness/l1/src/step.rs](harness/l1/src/step.rs) writes this as one generic `step<const N>` instantiated for both
layouts (`step_234`, `step_600`); [model.rs](harness/l1/src/model.rs) holds the layouts, pinned by the asserts in
`LAY` ([lib.rs](harness/l1/src/lib.rs)). Names are inferred. The Exch, Terms, L1Err and Why shapes follow
RE-006-node115-orderbook-p03-trigger-insert-5919780. The record type is a two-variant enum over one body, so its
8-byte tag is the niche of `Option<Rec>` (None = 2), and `Option<Leg>` at +0x30 is None at tag 2, as the drop glue
0x5b118c0 / 0x594a010 reads them. Callees are opaque local `#[inline(never)]` stand-ins that may unwind: `pub fn` for
the GOT callees, a closure padded with `black_box` calls for 0x50bdcd0. Their bodies are not compared.

Comparison (offline.log)
------------------------

| Window | Target | Built | Frame T / B | Raw equal bytes | Instr. equal, exact | regs masked | regs + stack masked |
|---|---|---|---|---|---|---|---|
| 0x5911dd0 | 2415 | 2171 | 0xc38 / 0x9c8 | 157 | 154 / 445 | 200 / 445 | 327 / 445 |
| 0x5912740 | 2415 | 2171 | 0xc38 / 0x9c8 | 158 | 154 / 445 | 200 / 445 | 327 / 445 |

Raw equality counts relocated fields as different (they are not filled from the target).

Known gaps: the build has no `panic_in_cleanup` pads (its drop glue is proven nounwind) and inlines the tag check of
`Option<Rec>` in the cleanup instead of calling the drop glue as 0x594a010; the reduce-only success block is placed
after the unwrap panic instead of after the non-reduce-only block; the target keeps 0x800000000000001b as the base of
its 64-bit constants, the build 0x8000000000000000; the taker side choice after the netting check uses cmov in the
build and branches in the target; the build frame is 0x270 smaller. Variants (--variants, numbers per copy): codegen units 256 give 3674 B, 199 / 303 (the build then inlines the
record drop and splits the records into scalars); `Leg` with a third unit variant instead of `Option<Leg>` gives
5056 B, 91 / 257; px and side read after the reduce-only check give 2181 B, 212 / 313 (more equal with registers
masked, fewer with the stack masked too); the user pair built directly gives 2062 B, 193 / 309. The records as a
tuple instead of an array give the same bytes as the array, so the source does not decide between them.

Unknowns: real names and full layouts of the exchange, the orders, the records and the quote result; what the
function pointer passed to 0x447fe90 does; why the LazyLock is forced without being read.
