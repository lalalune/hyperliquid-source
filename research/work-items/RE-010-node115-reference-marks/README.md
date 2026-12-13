# RE-010 · Arm 24 reference mark calculation

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `043140db1f03cf49f10d462436a5f385ad28abb3`. MIT. Offline static
analysis. Scope covers src/action-dispatch/src/reference_oracle.rs,
reference_oracle/{marks,prices}.rs and tests/handler_admission/reference_prices.rs.
This replaces the mark callback of RE-010-node115-reference-prices. The
earlier isolated tests now run with full book inputs.

## Observations and interpretation

* 0x366d40f calls 0x4479c90 with the converted Spot and ExternalPerp
  maps in R8 and R9. The calculation copies clearinghouse +0x1f8
  (ring via 0x45808b0 or tree via 0x39228f0) and +0x218 through
  +0x237. The map and its copied timing words are dropped on return.
* 0x3d73330 calls 0x37bf240 to pair asset keys with existing oracle
  values. The 96-byte row at +0x150 supplies a timestamp at +0x10
  and value at +0. Add **20 seconds** (0x459b70, 0x15ed960,
  0x162a9a0 and 0x16290d0), clamping to the last date on overflow.
  At 0x37bf4ab through 0x37bf4db a missing or expired value becomes
  zero. Equality includes the price.
* 0x37bf540 builds another vector using +0x110 of each 288-byte book
  and the first absolute signed keys (0x46df820). Use the floor
  midpoint only for two nonzero sides. 0x38b7343 and 0x38b7374 check
  length and **all** keys before any sample. On mismatch the caller
  continues with the old premium map. Skip the +0x4c8 set. With two
  nonzero prices, 0x38b75f9 divides midpoint by the existing oracle
  price and subtracts one. A deviation over 0.1 takes the diagnostic
  branch at 0x38b7625, then clamps to [-1,1]. A missing price leaves
  the row alone. See 0x7a0612 and 0x7a0629. The status from the timing
  check at 0x38b7a9b is unused by 0x4479f0e.
* 0x3f187c4 initializes a new premium row with a 120 second window.
  0x38b7814 and 0x452602b use unit weight on the first sample,
  then nonnegative elapsed seconds with nanosecond precision. Strict
  excess over the window clears both accumulators, sample count and
  time and raises a short window to ten. Otherwise the old numerator
  and denominator are each multiplied by (1 - 1/window). Add the
  weighted sample with a fused multiply-add (0x63f0210 via 0x63f06a0
  to 0x63f0680 or 0x63f0690 on hardware supporting these forms), add
  elapsed to the denominator and saturate the increment of the count.
* 0x38b714b and 0x4525b70 require the sample count to reach the window,
  finite operands, absolute denominator at least 1e-15 and a finite
  result. At 0x38b71d0 use a zero premium on failure, clamp to [-1,1],
  add one and multiply by the spot price. Round half away from zero
  via 0x63efe40, saturate to u64 and enforce a minimum of one.
* 0x447a125 skips +0x4c8 members. Neither submission present skips
  the book. Otherwise take the available adjusted Spot and ExternalPerp
  values plus the book price. 0x38d26a0 obtains the latter by taking
  the median of nonzero sides and the unconditional +0x108 value
  (called last here), using last if that median is zero. 0x447a488
  indexes by position, independent of the earlier vector check.
* Exactly two candidates at 0x447a4d7 allow an additional price from
  a **copy** of the +0x238 row. At 0x4526026 divide the book price
  by ten raised to (six minus size decimals), sample it and convert
  the warm quotient via 0x5c43c60 and 0x421e9d0 with mode 2. Errors
  and zero are omitted. The +0x298 test affects temporary records,
  both paths join the append at 0x447a7dd. 0x452aec0 sorts as unsigned
  and uses the floor midpoint of the central pair for even counts.
  0x447a893 skips a zero median, otherwise 0x3ce0680 stores it.

## Replay and limits

```sh
e=research/work-items/RE-010-node115-reference-marks
python3 -B "$e/verify.py"
python3 -B research/work-items/RE-010-node115-reference-prices/verify.py
(cd "$e" && sha256sum -c MANIFEST.sha256)
cargo test --offline --locked --manifest-path src/action-dispatch/Cargo.toml --test handler_admission reference_prices::
cargo clippy --offline --locked --manifest-path src/action-dispatch/Cargo.toml --all-targets -- -D warnings
cargo test --offline --locked --manifest-path src/action-dispatch/Cargo.toml
cargo test --offline --locked --release --manifest-path src/action-dispatch/Cargo.toml
for c in node115-price-list-retain node115-open-interest-cap l1-shared action-wire exchange; do
  cargo test --offline --locked --manifest-path src/$c/Cargo.toml
done
cargo test --offline --locked --manifest-path src/hl-node/Cargo.toml --test e2e_node_runtime -- --test-threads=1
```

Python 3.14 and Capstone 5.0.7 checked 43 full FDE decodes and hashes,
2,268 individual instruction mutations, one switch cell, 11 slots and
20 data controls. At 0x63f0690 changing the low bit of the last byte
preserved all operands. The verifier explicitly reproduces that result
and changes bit 4 to test a different fourth register. Rust 1.95.0
passed 12 focused cases, strict Clippy, 189 dispatch tests per profile
and 3, 9, 8, 66, 77 and 10 other tests. Local paths abbreviated in logs.

The projection evaluates only samples consumed in this call. It assumes
valid calendar values, coherent book and account rows, ordinary finite
windows and state-preserving diagnostics. No claims for diagnostic
strings, unused timing flags, allocation, panic behavior, software FMA
fallback equivalence or raw identity. No captured program ran and no
milestone changed.
