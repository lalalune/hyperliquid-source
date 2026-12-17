# RE-006 #3915 — Which rejection wins above the limit-price cap?

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component orderbook. Control revision 9d3d8090c07c4a2f917f0c0b1bd55335d88df662.
The refreshed base in after.log has identical orderbook sources.

## Evidence

static.log records selected ELF VAs with bytes inside the 0x5901dd0 unwind
range, plus the table in .rodata. The unwind range alone gives no ownership
proof. The parent packet supplies the crossing and TIF names.

* 0x5901ffe and 0x59020e4 carry +0x90 into stack +0x40. The comparison
  against the absolute best key at 0x590256d uses this same operand as the
  unsigned cap check at 0x5902655..5d. The tag at +0xdc travels through
  stack +0x1a0 to ECX. 0x5902587 references five signed offsets from 0x936ecc.
* Crossing tag 0 returns the high bit plus 6 with the helper pair's payload.
  Non-crossing tags 1, 3 and 4 return the high bit plus 8. Both bypass the
  cap and write RAX at output +8 via 0x590234a. R9 goes at +0.
* Tag 2 and surviving tags can reach 0x590264b with EDI zero, R8 nonzero
  and stack byte +0x10 clear. JA takes values strictly above 10^15 to
  0x59027e1, returning the high bit alone at +8. Equality continues.

In `Book::insert_order`, BadAloPx and IocCancel precede the price cap
once the size, duplicate-ID and open-interest checks permit TIF dispatch.
The original TIF fixtures use unique IDs, ordinary size and no open-interest
cap. For a duplicate order ID, duplicate client ID or open-interest rejection
combined with a price above the cap, the reconstruction preserves its earlier
ExceedsMaxCap result. Native precedence for those conflicts remains unknown.
Passing the exact cap only establishes continuation at this branch. Later
tick rules, alternate modes, BBO helper internals and upstream reachability
remain open. Next trace the divisor returned at 0x5902669. No captured
execution, compiled comparison, normalization or gate claim.

## Offline reproduction

From the project root with make index fde-index output and GNU binutils 2.42,
retain the selected addresses in static.log (trailing spaces removed).

```sh
bin=artifacts/node/115/hl-node
sha256sum "$bin"
grep '^0x5901dd0' work/index/node-115-fde.tsv
objdump -s --start-address=0x936ecc --stop-address=0x936ee0 "$bin"
objdump -dw -Mintel --start-address=0x5901dd0 --stop-address=0x59027e9 "$bin"
python3 -m unittest tests.test_orderbook_match_tif_cancel_115
export CARGO_TARGET_DIR=$PWD/work/w5-target
cargo +stable test --manifest-path src/node115-orderbook/Cargo.toml --locked --offline -q --test adversarial_matching tif_before_price_cap -- --test-threads=1
cargo +stable test --manifest-path src/node115-orderbook/Cargo.toml --locked --offline -q
```

With the initial two TIF tests and control src/node115-orderbook/src/matching.rs,
before.log shows both focused failures. Replacing the patched
`req.limit_px.raw() > MAX_ORDER_CAP` with an inclusive comparison fails
the equality control in mutant.log. After restoring the strict comparison,
after.log records the initial 5 Python checks and 50 crate tests on Cargo and
rustc 1.97.1, including both tests in tests/adversarial_matching.rs.

## Conflicting admission checks

The first change moved the price check after every admission error. For a
resting ask at 100 and a second GTC ask of size 1 priced at 10^15 + 1,
reusing order ID 1 then produced DuplicateOid(1) instead of ExceedsMaxCap.
The target evidence above only establishes the order of TIF and price
checks. The correction keeps the previous result for these combinations.

`conflicts.log` retains the control run on `5331b798ae85e0b5cb41607ce254ad241ddc9712`,
the failing intermediate change and the corrected run. The conflict test
crosses three admission failures with GTC, ALO and IOC at three boundaries
(ask at the cap, ask above it, bid above it). All 27 cases check that the
resting order stays unchanged. The focused and full Cargo commands above
passed 3 and 51 tests respectively with Rust 1.95.0, offline.
