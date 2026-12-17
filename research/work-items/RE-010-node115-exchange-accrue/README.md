# RE-010 reserve interest update

Component `exchange`, issue #3919. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Which Rust source compiles to the complete FDE 0x36a0200..0x36a08ad? Its
behavior is recorded in [transitions](../RE-010-node115-exchange-transitions/).

Result: 1709 of 1709 bytes in extent, 1641 of 1641 outside operands.

## Observations

* Equal timestamps (date, second and nanosecond words) skip to the fee payment
  at 0x36a023b.
* All fallible arithmetic comes before the first write, at 0x36a0805. Any
  failure returns with the record unchanged.
* In both segments of the rate curve the division precedes the span check, and
  the overflow test of its result follows it.
* The fee conversion keeps a test for a nonzero result of zero shares, at
  0x36a0770 and 0x36a0794. It can never fail.
* The new indices are written by a loop with three states, 0x36a081a to
  0x36a087e: supply (+0x60), borrow (+0x40), end.
* Both saturation reports pass the location 0x6487460, `l1/src/qtys/mod.rs`
  835:1.

## Inferences

* The loop fits an iterator over a two-variant enum, supply first, with an
  index and a lookup returning `Option`. Derived enum iterators have this form.
  They also keep a back index, as the probe does, but leaving it out compiles
  identically. Arrays, ranges and chained single items did not reproduce it.
* The fee conversion is separate from the one for the two totals. With one
  shared function LLVM removes the zero test, for 1686 bytes.
* The failure value of each rate segment is marked as a cold path in the probe.
  Without the marks LLVM uses conditional moves. The original may have another
  cause for the branches.
* The two totals go through the same pair helper as in
  [the target delta](../RE-010-node115-exchange-target-delta/).
* All names are inferred.

## Comparison

[verify.py](verify.py) builds twice and reuses the operand checks and
corruption controls of the [three bodies](../RE-010-node115-exchange-three-bodies/)
packet. Every single-byte change of the target is rejected.
[bindings.json](bindings.json) lists the 17 operands: thirteen calls through
0x64dfaf8 (`__udivti3`), two through 0x64e4ea8 (the reporter at 0x4524e40) and
the report location twice. The location's contents differ by design, since it
names the probe's own file. The reporter is a stand-in. Neither callee gets
credit. Chrono 0.4.38 is the vendored copy.

No gate changes. The `exchange` identity gate stays false.

## Reproduce

Needs rustc 1.95.0. The dependencies are the vendored crates under `src/`, so
no registry access is needed. No captured code is run.

```sh
python3 -B research/work-items/RE-010-node115-exchange-accrue/verify.py
python3 -B -m unittest tests.test_exchange_bodies_115 -v
(cd research/work-items/RE-010-node115-exchange-accrue && sha256sum -c MANIFEST.sha256)
```
