# RE-006 #3915 — strict taker bounds in the standalone orderbook

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Control base `099b149387ad968e4369a68cbf2d2a20d762f2fd`. The final validation base is recorded in after.log. The change covers
`src/node115-orderbook/src/matching.rs` and `tests/integration.rs` in that crate.
The exchange has a separate sweep. Its existing size model is consistent
with this finding, but does not implement `Book::insert_order`.

## Observations

`static.log` retains selected unmodified instructions and bytes at ELF VAs,
FDE ranges, one relocation and the maker dispatch table. FDEs describe unwind
coverage. The parent packet identifies the book and TIF dispatch.

* At 0x5902e58..79 each level compares the absolute signed key with the limit.
  Equality passes on both sides. At 0x5902f31..5b the caller passes live lots
  from stack +0x148 in R9 and output +0x7b0 in RDI. In 0x5911dd0, +0x648
  initially holds those lots, +0x628 the high bit plus 27 and +0x650 tag 3.
  Equal 20-byte owners set tag 2 before the reduce-only read at 0x5911f30.
* 0x5912000 takes the unsigned minimum. The call through 0x64e5b20 at
  0x59120c8 may lower R15 and set maker tag 0. The second call at 0x59121aa
  compares RAX with that updated R15. JAE leaves the live quantity alone.
  Below it, +0x628 gets the high bit plus 3 or 4 according to RDX and
  +0x648 gets RAX. Zero returns without a fill. On the successful positive
  path R15 reaches +0x28 then +0x8b0, offset 0x250 in the fill at +0x660.
* The 0x2a8-byte return at 0x5911ee2 starts at +0x3b0. Thus +0x648 maps
  to caller +0xa48, copied to +0x148 at 0x59030d8. The fill copied to
  +0xc20 supplies +0xe70 at 0x59031ba. Subtracting that size at 0x590320a
  leaves zero on a strict cap. The fill count at +0x108 increments at
  0x59033c5. Both fill and no-fill arms dispatch through 0x936ee0 before
  checking the taker word at 0x59035f0.
* Table entry 2 points to 0x59034f0, which queues the maker OID in a
  40-byte row. Entry 3 goes straight to 0x59035f0. On a non-default taker
  word, zero fills branch to 0x590393e. Cleanup at 0x5949730 receives
  +0xc0 and releases the queue at relative +0x50/+0x58 with capacity times
  40 at 0x59498a5..bc. The error arm returns through 0x59037f2.
  With fills and zero live lots, 0x590366b falls through to 0x590367a
  clearing the flag initialized from inverted IOC at 0x5902c5a..f7.

## Inference and limits

Keep makers linked while following FIFO and advancing through prices.
Discard staged removals on a no-fill taker rejection. After any fill, keep
maker dispositions and close the clipped excess without another quote or
a crossed rest. Rust tracks the original unfilled amount for reporting.
`TakerLimit` is a local error/status name. The one-size oracle lacks the
second limit for distinguishing raw reasons 3 and 4. These tests assume
successful fill settlement and ordinary risk quotes. The conditional retry
at 0x590306b, settlement failure, exact external status encoding and helper
closure remain open. Next trace the retry predicate for maker tag 0.
No node execution, compiled comparison, normalization or progress claim.

## Offline reproduction

From the repository root after `make index fde-index`, use GNU binutils 2.42.
For the selected addresses in `static.log` inspect the following ranges.

```sh
bin=artifacts/node/115/hl-node
sha256sum "$bin"
grep -E '^0x(5901dd0|5911dd0|5949730)\b' work/index/node-115-fde.tsv
readelf -rW "$bin" | grep '00000000064e5b20 '
objdump -s --start-address=0x936ee0 --stop-address=0x936ef0 "$bin"
objdump -dw -Mintel --start-address=0x5901dd0 --stop-address=0x591273f "$bin"
objdump -dw -Mintel --start-address=0x5949730 --stop-address=0x59498c2 "$bin"
python3 -m unittest tests.test_orderbook_match_tif_cancel_115
cd src/node115-orderbook
export CARGO_TARGET_DIR=../../work/3915-target
cargo +stable test --locked --offline -q --test integration taker_bound -- --test-threads=1
cargo +stable test --locked --offline -q
```

`after.log` records Cargo and rustc 1.97.1, source and lock hashes, 5 Python
checks, 4 focused passes and 48 crate tests passed. For the controls copy
the patched crate to `work/3915-control/node115-orderbook` with sibling path
dependencies symlinked to their originals. Run the focused command there
with the default target directory. In separate copies use these substitutions.

* `before.log` uses base matching.rs from the line starting
  `    pub fn insert_order(` through EOF, retaining only the new enum variants
  above it so identical tests compile. Three failures include four fills
  instead of two and a crossed GTC rest after a zero quote.
* `mutant.log` changes `if taker_max < trade_sz {` to
  `if taker_max <= trade_sz {`. Three failures include loss of the valid
  two-lot GTC residual when the best ask moves beyond the limit.
