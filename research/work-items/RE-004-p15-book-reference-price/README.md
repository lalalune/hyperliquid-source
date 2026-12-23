# Book reference price on node #115 (0x38d26a0, 0x38d2790, helper 0x3dc44c0)

- Target: `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Component: `orderbook` (method on the book; callers in clearinghouse oracle compute and spot orders). Issue #11389.
- Result: both 232-byte functions and their shared 431-byte `from_iter` helper 0x3dc44c0 are **equal outside
  unplaced relocation fields** (0 differing bytes; 28, 28 and 20 relocation bytes; 826 of 895 bytes raw-equal).
  Two clean builds of the committed harness give the same bodies (offline.log).
- 0x3dc44c0 is `alloc` code (Vec::from_iter for this iterator) and carries the `rust-alloc` dependency tag.

## Observations

- Both functions have the same code; they differ only in the first callee: 0x38d26a0 calls 0x46df5c0, 0x38d2790
  calls 0x46df360 (both registered as "best price of both sides", RE-006-node115-orderbook-best-prices).
- The callee gets an sret slot, `&self.sides` (+0xa8) and `self`, and returns two words. The third argument is
  unused by the callee but still passed; the other caller of 0x46df5c0 (0x38e0100) passes it too.
- The two words are placed in a `[(tag 0, bid), (tag 1, ask)]` array iterator and collected by 0x3dc44c0, which keeps
  the nonzero words. 0x3dc44c0 is shared by both functions, so its iterator type does not depend on the book type.
- The +0x108 word is pushed unconditionally (RawVec::grow_one through the GOT), the median is taken by 0x452aec0
  (copy, sort_unstable, middle element or midpoint, 0 for an empty slice), and the +0x108 word is returned when
  the median is 0.
- Callers reach both functions through GOT entries (0x64e4e78 and 0x64e9558): 0x22e4a58, 0x38b9911, 0x447a4a6,
  0x45278aa, 0x5361ef8 call 0x38d26a0; 0x3c11862 calls 0x38d2790.

## Source shape that reproduces it (harness/ob/src/lib.rs)

- A non-generic `price` per book type (a macro, not a generic method: a generic method is instantiated in the
  calling crate and gives a local grow_one and other call forms), keeping the callee result in a named local
  (`let best = ...; [(Bid, best[0]), (Ask, best[1])]`; destructuring with `let [bid, ask]` reuses the slot and gives
  a 0x48 frame instead of 0x58).
- The pair-to-vector step in a non-generic `#[inline]` helper, so one `from_iter` serves both types.
- `median` private to the crate (direct call); a `pub` median is called through the GOT.
- `best` in a different codegen unit from `price`. rustc places inherent methods with their self type, so the
  sides type lives in its own module, and both modules get filler functions (`bulk!`) so the small units are not
  merged. In one unit LLVM drops the unused argument or promotes the pointer to the loaded words.

## Inferences and stand-ins

- The names Book, Sides, LevelA, LevelB, best, price, median and the padding fields are ours. Only the offsets
  (+0xa8, +0x108) and the call shapes come from the target. src/exchange/src/spot_orders.rs and
  src/clearinghouse/src/oracle_compute.rs already describe the same computation.
- `best` is a stand-in body (B-tree first key); it is not compared. The bulk! functions are a build device.
- 0x452aec0 (median, 340 B) is not registered: the harness median is 323 B (not investigated further).
- Relocation fields are masked; the callee identity per field is listed in comparison.json (best, from_iter,
  grow_one, median, dealloc, dealloc, _Unwind_Resume) and agrees with the #115 call targets above. The harness
  deallocates with _rjem_sdallocx where #115 calls through GOT entry 0x64df4a0; both are 6-byte GOT calls.

## Reproduce

```sh
(cd harness && CARGO_INCREMENTAL=0 CARGO_TARGET_DIR=$TMPDIR/bra RUSTFLAGS='-C save-temps -C symbol-mangling-version=v0' cargo +1.95.0 build --release --offline --locked)
python3 compare.py --build $TMPDIR/bra        # compare a fresh build
python3 compare.py                             # verify the stored result
python3 tools/run_tests.py --only tests/test_p15_book_reference_price_115.py
```
