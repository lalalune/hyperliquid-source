# RE-010 #3919 · Ordered overflow reports on accepted perpetual fills

Exchange, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Original ledger base `7f21f18d2f99514a8d8d5c84635931ecb883bada`.
Fee replay and current fixture base `92dc5ff75edd30fdebf501815eac71a94b4fa120`.
Which diagnostics accompany writes of absolute size and recent open interest,
and when do they occur relative to the opposite side?

## Reproduce

From the repository root with Python 3.12.3, Capstone 5.0.7, Rust 1.95.0
(59807616e) and the cached locked exchange dependencies on Linux x86-64:

```sh
d=research/work-items/RE-010-node115-exchange-perp-fill-positions/ledger-overflow-order
cargo +1.95.0 build --locked --offline -j4 --manifest-path src/exchange/Cargo.toml --target-dir work/m3919/build
python3 -B "$d/replay.py" > work/m3919/replay.txt
diff "$d/fee-after.txt" work/m3919/replay.txt
cmp work/m3919/target.txt work/m3919/rust.txt
cargo +1.95.0 test --locked --offline -j4 --manifest-path src/exchange/Cargo.toml --target-dir work/m3919/build
```

For the fee baseline build the exchange source at 92dc5ff75e and run the
current replay. Expect exit 1 and the final four lines in fee-before.txt
(trailing space removed). The current parent compare.rs incorporates the
constructor changes formerly made in the ledger replay. Only the returned
diagnostic list is appended to its output in ignored work. Only the
independent Rust runs natively. The parent static interpreter binds the
target, FDEs and caller edges. No captured executable is launched.

## Evidence

fee-after.txt includes complete FDE hashes, selected raw bytes in ELF VA
coordinates, trace PCs and both final ledger words as unsigned bit patterns.
The parent bindings check 0x4486085 to 0x42020f0, 0x448637d to 0x4472010,
and both calls at 0x4202384 and 0x420442c to 0x4206f70. The latter helper
already has a catalogue entry under assets. The seed list is empty.

* At 0x4202346 a nonzero mode selects isolated funds. The subtraction
  at 0x4202358 branches on signed overflow to 0x4202419. The callback
  at 0x4202443 precedes both the saturated store at 0x4202361 and
  the equal-size update at 0x4202384. Cases 39–46 use cross cash and
  a 500-unit maker rebate. Headroom 0 and 499 triggers the callback,
  500 and 501 skip it. In cases 40 and 42 the charge report precedes
  size and both interest reports.
* At 0x420700b subtraction of the old magnitude branches on overflow
  to 0x4207075. The call at 0x420709b precedes the store at 0x4207010.
  Adding the new magnitude at 0x4207029 can instead reach 0x42070d0,
  then store at 0x42070d6. The equal-size fee step can itself underflow.
* The main DEX path adds the priced magnitude change at 0x447260a.
  Overflow reaches 0x4472983, calls at 0x44729a7 and writes at 0x44729ad.
  Each of the four sites calls via 0x64e4ea8, resolved to 0x4524e40.
  Case 1 sees size, interest, size, interest. Named DEX controls 36–38
  skip the interest report even at the upper bound.

## Implementation and comparison

In src/exchange/src/perp_fill_positions.rs the existing Report categories
Accumulator, Size and Notional represent the charge balance, absolute size
and recent interest by inference. They
do not encode native diagnostic text or distinguish add from subtract.
The recent-interest result is staged with each side so bid diagnostics
precede ask processing while preserving the existing local validation policy.
Both size operands are checked magnitudes, so subtraction can only overflow
downward and addition upward.

In the initial ledger comparison the Rust projection differed on 23/39 rows. That update
matches 39/39 unmasked including the parent account, position, index and fee
columns and the added ordered categories. The 36 main cases vary direction,
close/reversal and signed bounds. Three named cases exercise the DEX branch.
Inverting each overflow condition separately in interpreter memory changed
the observed output. before.txt and after.txt retain the input and output
digests and the first baseline discrepancy. The replay was repeated with
identical output. No two-build code identity comparison was performed.

The extended comparison against 92dc5ff75e found 4/47 rows missing the
charge report. With the checked subtraction and report, all 47/47 match
including the earlier 39. fee-after.txt records the four branch inversions
and output digests. fee-tests.txt covers the current build. The earlier
before.txt, after.txt and tests.txt remain historical ledger results.

## Results and limitations

This is a bounded semantic correction. Negative totals are synthetic boundary
states, with no assertion of live reachability. The parent map, logging and
distribution hooks remain synthetic. No claim covers native panic behavior,
diagnostic formatting, complete relocation or data closure, whole fills or
whole ELF identity. No new registration or gate is requested. Isolated extreme rebates did not pass
the initial fill decision in exploratory cases. Some opposite-side probes
reached the unmodelled call at 0x469bc19 to 0x46ec470. Neither is included
in the 47 accepted cases. Next resolve that call before extending the corpus.
