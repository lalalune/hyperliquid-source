# RE-010 #3919 · Cross margin reports before the position write

Exchange, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base c22948a3459425bd99bc0475edde1b0b799e66ea. Does the prepared fill
emit diagnostics when saturation leaves the final account words unchanged?

## Reproduce

From the repository root on Linux x86-64 with Python 3.12.3, Capstone 5.0.7,
rustc 1.95.0 (59807616e), cached exchange dependencies and the authenticated
FDE index. Only the new Rust harness runs natively. The parent Python
interpreter reads the captured ELF as data.

```sh
d=research/work-items/RE-010-node115-exchange-perp-fill-positions/margin-fold-reports
cargo +1.95.0 build --offline --locked -j4 --manifest-path src/exchange/Cargo.toml --target-dir work/m3919/build
python3 -B "$d/replay.py" > work/m3919/replay-fold.txt
diff "$d/after.txt" work/m3919/replay-fold.txt
cmp work/m3919/fold-target.txt work/m3919/fold-rust.txt
python3 -B "$d/../ledger-overflow-order/replay.py" > work/m3919/replay-ledger.txt
diff "$d/ledger.txt" work/m3919/replay-ledger.txt
cmp work/m3919/target.txt work/m3919/rust.txt
cargo +1.95.0 test --offline --locked -j4 --manifest-path src/exchange/Cargo.toml --target-dir work/m3919/build
```

For before.txt use this packet against the base exchange build. Expect exit
1. For old-sites.txt run the base ledger replay against the changed build.
Its four-site projection misses the value fold on all eight rebate rows.
The revised ledger replay tracks the extra site only during the call at
0x44720f6. Its earlier fee-after.txt remains a historical result.

## Evidence

after.txt gives ELF VA ranges, full FDE digests, selected bytes, checked
edges and input/output digests. The prepared fill calls 0x4472010 at
0x448637d. At 0x44720f6 slot 0x64e6d20 resolves to 0x3beb980.

* 0x3bebbf2 adds the signed row contribution. Overflow branches to
  0x3bebc43, stores a saturated value at 0x3bebc5b and calls at 0x3bebc68.
* 0x4472118 subtracts the nonnegative requirement from that fold. Signed
  underflow takes 0x44728d6 and calls at 0x44728f9 before the positive
  part selection at 0x4472127. Both callbacks use 0x64e4ea8 → 0x4524e40.
* Cases 0–23 set maker and taker account +0x48 at 0x44859a0 and at the
  equivalent Rust boundary after preparation. With positions +20 and -20,
  mark 50000 and divisor 10, the fold adds ±1000000 and the requirement
  is 100000. Case 0 observes both additions overflow and the second
  subtraction underflow. Case 16 reaches the two exact limits without
  reports. The operand columns are unsigned register bit patterns.
  Each inverted overflow branch changes the projection in case 0.

## Implementation and comparison

src/exchange/src/perp_trade_limits.rs accepts a per-row overflow callback.
src/exchange/src/perp_fill_positions.rs supplies it only for the post-fee
fold and checks subtraction before clamping. Accumulator for a signed
balance addition and Notional for subtraction are inferred Rust categories
following the position model. The target establishes call order and count,
not those names. The parent compare.rs supplies the account, exposure,
fee and ledger columns. The harness adds ordered reports.

## Results and limitations

20/24 mismatches became 0/24. All 47 earlier ledger inputs match the
expanded projection. No masks. Synthetic balances test settlement only,
without claiming admission. The interpreter uses the parent's map and
distribution hooks. Repeated valuations outside the selected fold,
the diagnostic payloads, multiple simultaneous positions, native panic
paths and whole-function code/data identity remain open. No two-build
comparison, registration or gate requested. Next check arithmetic in
the exposure update called by 0x4207061.

The offline exchange suite passed 320 tests. On this base catalogue-check
exited 2 at tools/byte_progress.py:390. The merged code and data pin sets
omit RE-012-node115-small-bodies-03/records.json used by
node115-small-body-421a740 and node115-small-body-2a9fee0. Neither the
registry nor those records changed here.
