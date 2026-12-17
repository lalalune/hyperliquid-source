# RE-001 | Wallet result and signature diagnostics

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Baseline `043140db1f03cf49f10d462436a5f385ad28abb3` with local work.
Static inspection and independent Rust builds. No key, signing operation,
captured binary or network was used.

## Result boundary

The [22 callers](../RE-001-node115-foundation-wallet-gates) converge
through `0x64e1390` on `0x1588750..0x1588946`. Another call at `0x278621d`
uses the same pointer and places the next value at output +72. The wallet
wrapper copies 32 bytes from its third argument and calls `0x15f7d90`.
The producer writes 2 at +64 on failure, or 1 and a two-bit value at
+64 and +65 on success. The caller handles tag 2 and a clear low bit
separately, then uses discriminant 3 and the unwrap site at
`base/src/wallet.rs` line 31 column 66. Its vtable at `0x63ff158` gives
40 bytes and alignment eight.

On success two four-limb zero tests feed the Choice barrier at
`0x168be60`. Each failed check reaches an assertion at the vendor
`subtle/src/lib.rs` line 701 column 9. The caller adds 27 to the recovery
byte, preserves the two groups of four 64-bit limbs and writes just one
byte at output +64. The result has 72 bytes of storage including alignment.
The seven padding bytes have no value contract.

[driver.rs](driver.rs) uses the pinned public k256 and primitive-types
crates to rebuild this path against the integrated Signature. The original
choice of public APIs, intermediate wide type and unused error variants
remain inferences. Converting the error via an explicit map produced a
502-byte candidate with a different order of OR instructions. The From
conversion and question-mark propagation reproduce the complete function.
The test suite exercises only synthetic scalar formatting, layout and the
public recovery ID range. The entry point retains a function pointer for
comparison.

## Field types

The older [formatter probe](../RE-001-node115-foundation-byte-matches)
used a placeholder scalar and a 64-bit v. Its outer call sites alone could
not establish the data types. In the five formatters beginning at
`0x1534160`, `0x2d48580`, `0x4fb3660`, `0x53d4eb0` and `0x5aa77b0`,
the first two fields use a 32-byte receiver. The vtable targets
`0x5bb78e0`, a jump to the [U256 Display implementation](../RE-002-node115-vendor-overflow-census)
at `0x5bb7a30`. The final field uses an eight-byte **reference**.
At `0x15eb770`, `0x24a6c50` and `0x56161b0`, the
[numeric formatter](../RE-002-node115-wave20-num-fmt-link) loads a pointer
and reads a byte through it. This agrees with the wallet store.
[log_settings.rs](../../../src/node115-base/src/log_settings.rs) now uses
u8 for v and prints the two little-endian arrays as unsigned decimal values.
The independent formatting code was checked against primitive-types for
each bit position, its complement, and all 256 possible final bytes.
No additional byte credit is taken for the formatter implementations.

## Offline comparison

[verify.py](verify.py) checks complete FDEs against Rust ELF object
functions. Two builds agree on [raw code](rebuilt.hex) and
[records](records.json). The three windows total 564 bytes including
the 11-byte subtle barrier and 51-byte core assertion wrapper. 513 bytes
match raw. All 508 bytes outside the 14 four-byte relocation operands
match. The checker verifies the operand destinations, vtable layouts,
source locations, all 36 exception-table bytes and four unwind regions.
Only the 502-byte wallet function counts as first-party code. The producer
and error destructor still differ in extent. Both negative comparisons
are retained. No equivalence of those helpers, the entire wallet, the
component or the ELF is inferred.

Run from the repository root with the locked crates cached locally.
The [offline log](validation.txt) includes the integrated test counts.

```bash
p=research/work-items/RE-001-node115-foundation-wallet-result
for i in a b; do
    out="$PWD/work/wallet-result-$i"
    cargo +1.95.0 rustc --offline --locked --release --bin driver --manifest-path "$p/Cargo.toml" --target-dir "$out" -- -Csave-temps
    python3 -B "$p/verify.py" "$out/release/deps"
    cargo +1.95.0 test --offline --locked --release --manifest-path "$p/Cargo.toml" --target-dir "$out"
done
cargo +1.95.0 test --offline --locked --manifest-path src/node115-base/Cargo.toml
cargo +1.95.0 test --offline --locked --manifest-path src/node115-base/Cargo.toml --features tokio-supervision
```

## Migration

The packet comes from [PR #11149](https://github.com/lalalune/hyperliquid-source/pull/11149)
at `7adac285933c50483f273e3400e0e67514ae64f7`. The original builds used edition 2024.
Both builds in the [current log](validation.txt) use edition 2021 with rustc 1.95.0,
ThinLTO, optimization level 3 and checked overflow. The object bytes are unchanged;
only two anonymous symbol suffixes in the records differ.
Registered as one first-party Foundation window. No gate change.
