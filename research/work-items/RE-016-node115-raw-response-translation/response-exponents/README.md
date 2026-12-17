# RE-011 #3922 Forwarded response exponents

Component evm-rpc, Linux x86-64 #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source base 049fa39ab48b5007b901d812271534f62611fef5.
Independent Rust in src/node115-raw-response-translation/collect.rs.

## Reproduce

Run at repository root. For baseline.txt use the same probe with the
base collector, retaining the cases line before the mismatch assertion.
Only the rebuilt Rust runs. The node is static input.

```sh
s=src/node115-raw-response-translation
d=research/work-items/RE-016-node115-raw-response-translation
python3 -Bu $d/response-exponents/check.py
for opt in '' --release; do cargo test --offline --locked --manifest-path $s/Cargo.toml $opt -q; done
cargo clippy --offline --locked --all-targets --manifest-path $s/Cargo.toml -- -D warnings
rustc -V
readelf --version
sha256sum artifacts/node/115/hl-node $s/{Cargo.lock,collect.rs}
```

## Evidence

Change types: non-ui

Proof of change: 0x1700040 sends either sign to 0x16ffcf0. ELF VA
0x16ffd34 calls 0x1700420 for E/e with initial scale zero. The first
byte after optional sign is consumed before validation (13), EOF gives
5. The next digit is consumed before checking the signed 32-bit limit.
The tail jump through 0x64e1348 resolves to 0x5c525c0. Its inverted
exponent sign OR zero-significand flag selects a digit drain returning
signed zero. Otherwise it returns 14 immediately.

At 0x1700531 the overflow flag selects a saturated exponent. The
unpack/subtract/add converts the unsigned significand before scaling
(see sibling response-integers for lane details). Division repeats
in chunks of 308 until zero or table range. 0x64e1330 relocates to
0x945558. All 309 binary64 words equal independently rounded integer
powers. The Rust table uses decimal conversion. Positive overflow and
infinite product give 14. Assumes nearest-even IEEE operations.

Runtime logs: offline.log retains indexed FDE hashes and selected
instructions, relocations, data, samples and tool versions. check.py
uses actual table bytes and probe.rs observes tag, bits and outer
cursor or syntax code and cursor. The historical response-integers
probe expects pauses on exponents and belongs with its original revision.

Test results: 13,082/13,082 static model comparisons passed from zero
on base. Sign removal, subnormal flush and error-code swaps detected.
20 tests per profile and Clippy passed. No compiled identity, masks,
runtime behavior, error allocation, registration or gate claimed.
Next trace fractional and overlong integer significands.
