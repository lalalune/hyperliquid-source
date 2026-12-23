# RE-010 #3919 · Ordered overflow reports on accepted perpetual fills

Exchange, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source and fixture base `7f21f18d2f99514a8d8d5c84635931ecb883bada`.
Which diagnostics accompany writes of absolute size and recent open interest,
and when do they occur relative to the opposite side?

## Reproduce

From the repository root with Python 3.12.3, Capstone 5.0.7, Rust 1.95.0
(59807616e) and the cached locked exchange dependencies on Linux x86-64:

```sh
d=research/work-items/RE-010-node115-exchange-perp-fill-positions/ledger-overflow-order
cargo +1.95.0 build --locked --offline -j4 --manifest-path src/exchange/Cargo.toml --target-dir work/m3919/build
python3 -B "$d/replay.py" > work/m3919/replay.txt
diff "$d/after.txt" work/m3919/replay.txt
cmp work/m3919/target.txt work/m3919/rust.txt
cargo +1.95.0 test --locked --offline -j4 --manifest-path src/exchange/Cargo.toml --target-dir work/m3919/build
```

For the negative baseline run the build and same replay with the source
at the base revision. Expect exit 1 and the final four lines in before.txt
(trailing space removed). The script adapts the parent compare.rs fixture
to current metadata and order constructors in ignored work, drops the
unused supplied-size arm and appends the returned report list. Only the
independent Rust runs natively. The parent static interpreter binds the
target, FDEs and caller edges. No captured executable is launched.

## Evidence

after.txt includes complete FDE hashes, selected raw bytes in ELF VA
coordinates, trace PCs and both final ledger words as unsigned bit patterns.
The parent bindings check 0x4486085 to 0x42020f0, 0x448637d to 0x4472010,
and both calls at 0x4202384 and 0x420442c to 0x4206f70. The latter helper
already has a catalogue entry under assets. The seed list is empty.

* At 0x420700b subtraction of the old magnitude branches on overflow
  to 0x4207075. The call at 0x420709b precedes the store at 0x4207010.
  Adding the new magnitude at 0x4207029 can instead reach 0x42070d0,
  then store at 0x42070d6. The equal-size fee step can itself underflow.
* The main DEX path adds the priced magnitude change at 0x447260a.
  Overflow reaches 0x4472983, calls at 0x44729a7 and writes at 0x44729ad.
  Each of the three sites calls via 0x64e4ea8, resolved to 0x4524e40.
  Case 1 sees size, interest, size, interest. Named DEX controls 36–38
  skip the interest report even at the upper bound.

## Implementation and comparison

In src/exchange/src/perp_fill_positions.rs the existing Report categories
Size and Notional represent the two ledger quantities by inference. They
do not encode native diagnostic text or distinguish add from subtract.
The recent-interest result is staged with each side so bid diagnostics
precede ask processing while preserving the existing local validation policy.
Both size operands are checked magnitudes, so subtraction can only overflow
downward and addition upward.

The previous Rust projection differed on 23/39 rows. The updated projection
matches 39/39 unmasked including the parent account, position, index and fee
columns and the added ordered categories. The 36 main cases vary direction,
close/reversal and signed bounds. Three named cases exercise the DEX branch.
Inverting each overflow condition separately in interpreter memory changed
the observed output. before.txt and after.txt retain the input and output
digests and the first baseline discrepancy. The replay was repeated with
identical output. No two-build code identity comparison was performed.

## Results and limitations

This is a bounded semantic correction. Negative totals are synthetic boundary
states, with no assertion of live reachability. The parent map, logging and
distribution hooks remain synthetic. No claim covers native panic behavior,
diagnostic formatting, complete relocation or data closure, whole fills or
whole ELF identity. No new registration or gate is requested. Next trace
the separate fee-balance overflow at 0x4202443 against the same report order.
