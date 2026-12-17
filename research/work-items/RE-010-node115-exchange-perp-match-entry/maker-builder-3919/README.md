# RE-010 #3919 · Where does the maker builder come from?

Exchange, Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
[Offline results](offline.log) give the reviewed revisions and Rust versions.
The [limit input trace](../limit-inputs-3919/) left the producer of slab
+0x78 open. It is the resting order's own placement builder.

## Observations from [static.log](static.log)

ELF VAs, ordinary prepared tag 2, empty child list, successful rest.
Each stack offset below is relative to that function's local RSP.

* 0x2c3cd21 passes wrapper input +0x48..+0xa8 by value via R8.
  In 0x23ea310 the first word's sign bit or R8+0x18 equal to 2^63
  skips the payload copy, leaving R13 at 2^63. Otherwise R13 takes the
  length at +0x28. The pointer at +0x20 supplies length × 32 bytes to
  0x23ea691. Zero length uses pointer 8 and R13 zero, a present value.
  0x23ea7b6 writes R13 at +0x308, relative to RDX = rsp+0x2b0 at
  0x23ea90b. The next words are the new pointer and the pair from
  R8+0x28. The 20 bytes at R8+0x38 follow at rsp+0x328.
* In 0x23ebea0 RBX retains that descriptor. The crossing path takes a
  separate copy from RBX+0x58 at 0x23ecb32. Rest uses RBX itself at
  0x23ede47. Two memcpy calls pass 0xe0 bytes to +0x150 and the first
  0xb8 onward to +0x7b0 around the count check. After risk success,
  four 16-byte moves from +0x808..+0x848 land at +0x948..+0x988.
  The order starts at +0x8d0. Only the first 56 bytes of those 64
  belong to the optional builder. Price starts at order +0xb0.
* Both 0x23ee9ca and 0x23eea45 pass a 0x110-byte copy at +0x410
  and book +0x80 to [slab insertion](../../RE-006-book-slab-link-115/).
  Link writes stop at +0x20 exclusive. The append and vacant-slot
  copies at 0x23cd507 and 0x23cd5a6 both address book +0x88's buffer
  at index × 0x110. The increment at 0x23cd625 is **level** +0x78.
  A later crossing checks the head index against book +0x90 and the
  slot tag against 2 before passing this slot in RDX at 0x23ecf75.
  This assumes the same live slot with no intervening replacement.
* 0x23f5664 selects null only for first word 2^63. Otherwise the
  pointer reaches quote input +0x20 via 0x23f56a1 and 0x448805d.
  The [builder layout](../../RE-010-node115-exchange-builder-fees/)
  interpretation follows the 32-byte share stride, fee conversion and
  recipient reads in 0x3c15ba0.

| Field | R8 at 0x23ea310 | RDX at 0x23ebea0 | Slab |
| --- | --- | --- | --- |
| Capacity or absent marker | +0x18 | +0x58 | +0x78 |
| Shares pointer | +0x20 | +0x60 | +0x80 |
| Length | +0x28 | +0x68 | +0x88 |
| Fee | +0x30 | +0x70 | +0x90 |
| Recipient | +0x38 | +0x78 | +0x98 |

## Debit inference and controls

0x3c15f2e converts the unsigned fee using the two exponent biases.
For the admitted 0..100 range the added debit is
`trunc((fee as f64 / 100000.0) * 1e9)`. The add at 0x3c15fb4
includes the positive base and trial amount. On carry, the returning
reporter path selects u64::MAX. The sum saved at rsp+8 is restored into
R13 for output +0x60. The later split addition at 0x3c162a0 targets
rsp+0x78 separately. 0x448808d selects the debit for division by 1e9
before 0x23f570c. Integer scaling by 10000 overshoots by one at fees
13, 26 and 52. The offset check projects all 56 byte positions on
each of four copy combinations. Flipping displacement bit 3 gives
zero correct positions in each. These are static operand checks,
including padding positions, with no comparison of inactive values.

## Rust blocker and reproduction

Changing only the builder from absent to fee 0 or 13 leaves both
`enter_perp_match` and `as_book_request` outputs identical. Changing
lots by one distinguishes both. The first fixture lacked a reference
price and returned MissingOracle. The final probe supplies it and a
reset interval using the existing trading fixture. This exercises
post-authorization projection only. The diagnostic prints equality
and asserts the lots control. It makes no acceptance claim.

`perp_pretrade.rs` returns a PerpRiskOrder without the builder.
`perp_order_ids.rs` adds only the ID. PerpMatchEntry is Copy and
constructs PerpBookOrder directly. Neither InsertOrderRequest nor
OrderRecord in node115-orderbook carries the builder. A change limited
to order IDs or match sizing cannot preserve the shares through storage.
No production edits. Next establish ownership through partial fills
and removal before extending the stored order and quote interface.

From the repository root with a fresh work directory and cached dependencies:

```sh
p=research/work-items/RE-010-node115-exchange-perp-match-entry
d=$p/maker-builder-3919
w=work/maker3919
mkdir -p "$w"
make index fde-index
(cd "$d" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/limit-inputs-3919/probe.py" | diff - "$p/limit-inputs-3919/static.log"
python3 -B "$d/probe.py" | diff - "$d/static.log"
git rev-parse HEAD
sha256sum artifacts/node/115/hl-node
cargo +stable -V
rustc +stable -V
export CARGO_TARGET_DIR=$PWD/$w/target
cargo +stable test --offline --locked --manifest-path src/exchange/Cargo.toml --test trading --test perp_match_size -- --test-threads=1
cat src/exchange/tests/trading.rs "$d/projection.rs" > "$w/check.rs"
deps=$CARGO_TARGET_DIR/debug/deps
rustc +stable --edition=2021 --test "$w/check.rs" -L dependency="$deps" --extern exchange="$(echo "$deps"/libexchange-*.rlib)" -o "$w/check" && "$w/check" --exact builder_projection --nocapture
```

Both revisions passed 4 sizing and 24 trading tests. Logs retain summaries
and diagnostic stdout. Dependency warnings and an existing unused Address
import remain. FDEs bound selected disassembly only. No operand masks,
captured execution, full quote replay, compiled identity or gate change.
