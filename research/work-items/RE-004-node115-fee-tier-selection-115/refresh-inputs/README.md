# RE-004 #3913 — supply and volume inputs for the daily tier worker

Component fees, Linux x86-64 #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 4eb8d3746d6c23ec365177eebe9aaf8c782589c0. Python 3.12.3,
rustc 1.95.0 (59807616e). Static analysis only.

## Reproduce

From the root using the checked-in lockfile

```sh
d=research/work-items/RE-004-node115-fee-tier-selection-115/refresh-inputs
python3 "$d/replay.py" | diff - "$d/cases.txt"
export CARGO_TARGET_DIR=work/fee/build
cargo test --locked --offline --manifest-path src/node115-fees/Cargo.toml --test refresh_inputs --test refresh_clock --test exchange_history
cargo test --locked --offline --manifest-path src/node115-fees/Cargo.toml
```

## Evidence

Change types: non-ui

Runtime logs: offline.log (Cargo paths shortened), cases.txt (ELF VAs,
FDE extents, target bytes and interpreted cases).

Test results: four focused and all 180 crate tests passed, 72/72 supply and denominator
combinations matched. Three separate in-memory mutations changed outputs.

Proof of change: callers previously supplied the three scalar arguments
independently. src/node115-fees/src/selection/driver.rs now prepares them
once from the exchange snapshot and builds a FeeSelectionRequest per user.

The driver walks the +0x590 map only for dword tag 1 at +0x80, using the
unsigned key at +0x88. The replay interprets 0x54c7b10 to 0x54c7e6c,
including the call at 0x54c7bec to 0x45547e0 for linear and wrapped deques
of 16-byte pairs. Capacity 8 and heads 0 and 5 exercise both segments.
The tree sentinel takes the inline search at 0x54c7b68. The leaf fixture
uses count +0xba, keys +8 and values +96. Both produce a presence word at
frame +0xa0 and payload +0xa8 before the clock gate. The payload of an
absent entry is ignored. The logical Rust map assumes unique sorted keys.

## Implementation and comparison

The spot fixture has one previous-day row (17, 900) and weighting enabled.
No perp DEXes. The replay reads the closure at dispatch argument RSI+16,
binds it as R13 in a separate worker frame and interprets 0x5b35b16 through
the argument setup for the direct call to 0x54c2af0. This binding is an
assumption across the scheduler. The log gives layout, tag, key, mode,
ECX date, R8 maker volume, and supply from R9 and the stack. A dash means
absent. Tag 2 misses even with an existing key. Zero remains present in
both modes. Supply is the interpretation from the parent selection packet.
The Rust test reuses each result for two synthetic addresses. The replay
checks the user pointer offset only. Mutations change tag 1 to 2, read a
deque key as payload, and point the volume capture at the presence word.

## Results and limitations

No claim for scheduler forwarding, full tree depth, storage mutation,
compiled identity, masks, relocation closure, registration or progress
gate. Next trace the closure through the unsplit 0x5b33d50 branch to
0x5b359e0 and compare worker selection at adjacent maker thresholds.
