# RE-004 #3913 — when does a fee volume refresh run?

Fees on Linux x86-64 #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base ef0b7529ffab83785704ff4aae997e1c473fd3a7. Python 3.12.3, Rust 1.95.0.

## Reproduce

From repository root, static ELF reads and independent Rust tests only

```sh
d=research/work-items/RE-004-node115-fee-tier-selection-115/refresh-clock
python3 "$d/replay.py" | diff - "$d/cases.txt"
CARGO_TARGET_DIR=work/fee/build cargo test --offline --locked --manifest-path src/node115-fees/Cargo.toml --test refresh_clock --test exchange_history
```

## Evidence

Change types: non-ui

Runtime logs: offline.log and cases.txt

Test results: three focused tests passed including 180/180 interpreted branches.

Proof of change: selection.rs previously exposed an unconditional exchange scan.
selection/driver.rs now distinguishes a skipped scan from a zero denominator,
before any packed subtraction, DEX iteration or overflow reporting.

The replay checks the driver FDE and the five direct sites in the parent
records against the ELF. It interprets the complete gate from VA 0x54c7c4c
until the skip at 0x54c85e8 or scan at 0x54c7cce, checking EBP on scan.
The raw gate and call bytes precede mode, old date, old seconds, new date,
new seconds, scan flag. Dwords are unsigned in the log. At 0x54c7cc8 JGE
compares dates as signed. Mode 2 uses JE at 0x54c7cb6 after computing
60 times hours plus minute within hour. Thus matching minutes on different
days skip, while 23:59 to midnight and a backward minute both scan.
Seconds of day is the interpretation of +4 and +0x64. No subsecond input
is read. The extreme dwords are arithmetic probes outside normal clock use.

## Implementation and comparison

FeeClock uses whole minutes. For seconds in 0..86400 the reciprocal products
and shifts at 0x54c7c61..0x54c7cb2 implement floors by 3600, 60 and 60
respectively. The ceilings of 2^43/3600, 2^37/60 and 2^33/60 have rounding
error below one multiplier unit, so the quotient error is less than one
divisor step. Hour and minute recombine to floor(seconds / 60).
Two in-memory mutations (JE to JNE and JGE to JAE) each reverse a decision.
Rust integration also checks minimum-date failure, zero and weighted volumes.

## Results and limitations

No compiled byte comparison, masks, helper or relocation closure, live
execution, registration or gate requested. Caller timestamp provenance,
supply extraction before this gate and parallel dispatch remain separate.
Next resolve the optional supply word passed to the tier callback.
