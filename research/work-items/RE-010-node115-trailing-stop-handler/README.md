# RE-010 · Trailing-stop orders

Component `action-dispatch`, arm 89, tag 0xdf. Linux x86-64 node #115
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All comparisons use static data from `artifacts/node/115/hl-node`.

## Observations

The [switch calls](../RE-010-node115-dispatch-switches/arms.tsv) reach
0x2c0bfa0, 0x285d440 and 0x514a080. The central wrapper passes false to
the class check even for reduce-only orders and calls 0x285d440 at
0x2c0c31e. That wrapper was already [compared](../RE-010-node115-fallible-handlers/README.md).
The direct and timed bodies independently test exchange byte +0xa71.
Zero returns tag 15, code 0xdf before cloning. Timed code uses the clone
at 0x520d6d0. The two paths then apply the same gates.

Offsets from the action tag are +8 for retracement kind, +0x10 for its
text header, +0x28 for size, +0x40 for the optional activation header
(high bit alone means absent), +0x58 for the asset and +0x5c/+0x5d
for isBuy and reduceOnly. The decoded action and detached referents are
required to be valid. Names follow the arm 89 wire definition.

1. Resolve the market through 0x64e5b38. Spot yields 0x104 with
   `Placing trailing stop orders` in both handlers. The projection
   reports this case as `DispatchError::PerpOnly`.
2. Size is limited to 100 bytes. At 0x3be4ba0, the
   [exact parser](../RE-002-node115-rust-decimal-parse-bindings/roots.tsv)
   and binary64 parser both must succeed. Compare the formatted value
   from 0x1506710 with the [normalized decimal](../RE-004-node115-decimal96-normalize/README.md)
   before scaling the original decimal with mode 0 and eight digits.
   Bad size text or comparison fails with 0xac. The unsigned magnitude
   must be smaller than 2^63−1.
3. The internal index divided by 10,000 selects a 0x510-byte DEX row.
   Market byte +0x1d gives the size precision. Values above eight or
   a remainder on division by 10^(8−precision) yield 0x6a. A quotient
   below one yields 0x62 even for reduce-only orders.
4. For a present activation, 0x28b5a70 / 0x518e370 parse the text
   and select 6−precision price digits. Kind 1 later applies the same
   rule to the retracement via 0x3d19800 and 0x274b760 / 0x57c70c0.
   These price conversions use mode 2 with half-even rounding and fold
   zero or scaler errors to 0xad. Both text fields have separate
   100-byte limits, with rejection 0x158.
5. Kind 0 calls 0x421e240. A trailing percent sign and an integral
   value after multiplication by 1,000 are required. Subtraction of
   50,001 and unsigned comparison to 2^64−50,000 accept exactly
   1 through 50,000. Other successfully parsed values return 0xde.

The calls at 0x285de83 and 0x514a9fd receive the original user and
a request with five qwords (kind, retracement units, perpetual index,
lots and activation ticks or zero), then the inverted buy bit and the
unmodified reduce-only bit. Success returns tag 6 with a qword at +8.
Errors return tag 15 with the status at +0x10.

## Comparison scope

The public safe view forwards the typed request to the continuation.
The trace uses synthetic heap, copy, market, decimal, percentage, scale,
price precision, drop and exchange calls. It follows the actual clone,
activation conversion and price wrappers, including tail deallocation.
The two activation bodies and the two price wrappers agree across all
instructions after binding separate drop calls and PC-relative fields.
That comparison is between target copies. The Rust tests use real
decimal and scaling code with the same synthetic input strings.
The vectors cover 86 cases from both handlers and two additional
callee failures in each handler. Full parser equivalence, metadata
panic paths, unwind, unmodeled error payloads, exchange mutations,
full Rust identity of the handlers and final linking remain open.
The safe input model uses the existing TWAP perpetual precision map
for the same metadata byte and rejects invalid price precision.

The shared formatter is rebuilt from the production function in
`src/action-dispatch/src/trailing_stop.rs` with only its visibility
changed for the isolated driver. Ordinary fixed precision and the
default allocator produced 284 bytes. Dynamic precision 8 and the
locked jemalloc build give 292 bytes, matching 260 raw bytes and
all 260 outside eight four-byte PC32, PLT32 and GOTPCREL operands.
Each field has addend −4. The verifier checks each linked operand,
the eight format bytes, slots and imported symbols. No other masks.
The standalone clone and price wrapper experiments remained unequal
and receive no credit. The formatter is outside the 105 dispatch FDEs.

## Evidence

Change types: non-ui

Test results: Linux x86-64, working tree based on
`043140db1f03cf49f10d462436a5f385ad28abb3`. Six new handler tests
passed with the full release crate and exchange tests. Three early
test assumptions were corrected. The selector reports AssetOutOfRange,
the first binary64 example rounded back to the original eight digits,
and a 98-digit fractional part hit the exact parser before activation.
The 100-byte boundary case now uses leading zeros.

Proof of change: [Checked instructions](sites.tsv), [rebuild and coverage](records.json),
[raw Rust body](rebuilt.hex) and [paired requests](vectors.tsv).
Negative tests alter every formatter operand, its literal, instructions,
the timed drop destination, the input digest and both side inversions.

Runtime logs: [Offline verification](validation.txt). No captured
executable was launched. The recorded rebuild reused the locked
release dependencies via `--deps work/re010-identity/htarget/release/deps`.
The same build can be prepared from the existing comparison lockfile.

```sh
p=research/work-items/RE-010-node115-trailing-stop-handler
python3 -B "$p/verify.py" --rebuild
python3 -B -m unittest -v tests.test_action_dispatch_trailing_stop_115
cargo +1.95.0 test --offline --locked --release --manifest-path src/action-dispatch/Cargo.toml
cargo +1.95.0 clippy --offline --locked --all-targets --manifest-path src/action-dispatch/Cargo.toml -- -D warnings
cargo +1.95.0 test --offline --locked -j 2 --manifest-path src/exchange/Cargo.toml --tests
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
