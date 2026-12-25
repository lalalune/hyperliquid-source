# RE-004 #3908 assets · scaled spot price and all 256 binary64 divisors

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `28dd03e60f468a231df0c533d47479ba3dfb55dd`. Packet-local Rust,
comparison and offline evidence. No changes to the parent or registry.

## Reproduce

From repository root on Linux x86-64 with rustc 1.95.0 (LLVM 22.1.2),
GNU ar, Python 3.12.3 and Capstone 5.0.7:

```sh
q=research/work-items/RE-004-i3908-b9-price-band-and-average/spot-f64-placement
(cd "$q" && sha256sum -c MANIFEST.sha256)
bash "$q/build.sh"
objdump -d -Mintel --start-address=0x50be9e0 --stop-address=0x50bea85 artifacts/node/115/hl-node
```

The script verifies the parent manifest and extracts its MIT Rust metadata
types into work/i3908/float. prepare.py aligns observed panic coordinates.
scale.rs uses only std. Both optimized overflow-checked builds agree and
the tested rlib contains the compared object (ar and cmp). Only locally
built cases execute. result.log is stdout including raw bytes and hashes.

## Evidence

ELF VA [0x50be9e0,0x50bea85) is one complete .eh_frame FDE. The pair
bound precedes quote and base bounds (0x50be9e8, 0x50be9fe, 0x50bea07).
Rows use 32 and 344 byte strides. The quote byte +73 minus base byte +72
branches on borrow at 0x50bea24. The unsigned conversion uses two SIMD
constants. The final divsd at 0x50bea51 indexes a binary64 table by the
zero-extended difference. Price and precision names are inferred.

The independent size conversion at 0x50beb30 supplies both constants and
the table address via 0x50beb79, 0x50beb81 and 0x50beb95. The reference
precision and sibling band witnesses supply relocated panic records,
path and GOT calls. See place.py and side-band-placement/compare.py.
The table [0x91b7c0,0x91bfc0) matches compile-time repeated multiplication
by ten in all 2048 bytes. Rounding each exact integer power individually
fails at 195 indices, first at 25 by one ULP. This proves table contents,
without establishing the original construction method.

## Implementation and comparison

Taking pair indices before borrowing token rows reversed the loads at
+18..+27. Borrowing the slice first resolves that difference. This object
matches 129/165 raw and 165/165 after nine actual PC32/GOTPCREL fields,
zero masks. The existing node115-fp-w5-assets-50be9e0 candidate reports
137 raw with seven fields. Consider this placed alternative once for that
same extent. Do not add table coverage without checking overlap.

The Rust driver checks all 256 divisors with 0, 1, 2^53 ± 1 and u64::MAX.
The oracle divides Python binary64 conversions by target table entries
and compares all 1280 result bit patterns. Zero still triggers invalid
pair, quote, base and precision errors. The four observed panic sites
match relocated file/line/column records. Every single-byte flip across
165 code and 2048 table bytes and all nine shifted destinations failed
equality. No captured execution.

## Results and limitations

The comparison covers one function, its table, constants and reference
destinations. Panic bodies, global linkage, unwind identity and the full
assets denominator remain open. No gate requested. Next compare both
dual-price callers for shared table identity and error order.
