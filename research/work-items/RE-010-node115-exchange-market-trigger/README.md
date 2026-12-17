# RE-010 · Exact-tick market trigger limit

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Does the market-trigger ask advance even at an exact tick? This
corrects the interpretation of step 5 in
[perpetual preparation](../RE-010-node115-exchange-perp-orders/).
Files changed are `src/exchange/src/trading.rs` and
`src/exchange/tests/trading.rs`. The earlier replay gave the same
answers on its cases because the order price or the distance from the
notional cutoff hid this difference.

0x2894ca3 calls 0x2891e00. 0x517ac6d and 0x517bd5d call 0x5a00e70.
After the multiplication by 1.1 or 0.9 and rounding, the helper divides
by the tick. The 0x2891f0b and 0x5a00f7b increments have no remainder
test. 0x2891f1b and 0x5a00f8b restore the original quotient only for
side zero. Thus an ask uses the next strictly higher multiple of the tick.
Both paths retain the minimum of one. The caller uses the larger of
this value and the converted limit price for its second notional check.

For a low-tier market ask with trigger 10,000, limit 9,000 and
555,555,555 lots, the adjusted limit is 9,001. Multiplying by 9,000
would fit under 5 trillion. Multiplying by 9,001 exceeds the cap.
The observed reply is 0x6c with binary64 5,000,000. The otherwise
identical non-market trigger passes.

## Evidence

Change type — non-UI. With Rust 1.95.0 and cached dependencies run

```sh
python3 -B research/work-items/RE-010-node115-exchange-market-trigger/verify.py
(cd research/work-items/RE-010-node115-exchange-market-trigger && sha256sum -c MANIFEST.sha256)
```

[Replay](verify.py) reuses the three checked batch callers and Rust
driver of the earlier packet, with the same modeled memory operations
and exclusions. It checks the direct edges and hashes both helper
extents. Cases bracket the two quotient cutoffs across four magnitudes,
three decimal settings, both sides and both trigger kinds. The controls
invert the conditional move on two aligned asks per layout.
[Records](records.json) pin those observations and the stream hashes.
Raw streams regenerate under `work/exchange115/market-trigger`.

[Offline logs](validation.txt) include the first failure and all
differing row indices. Before the correction the Rust driver accepted
44 rows per layout for which the node returned 0x6c. Afterwards all
828 comparisons match and all six changed cases switch to success.
The 7,065 earlier comparisons and 33 controls still pass. This test
covers prepared perpetual batches only. Spot orders, execution after
admission and compiled byte identity remain separate. No gate change.
