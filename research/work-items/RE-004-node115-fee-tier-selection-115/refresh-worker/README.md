# RE-004 #3913 — unsplit refresh worker

Fees, Linux x86-64 node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 9f6e05b158eefcc434ade7d7dc26c44e3826ca1f. Static only.

## Reproduce

From the root with Python 3.12.3 and rustc 1.95.0

```sh
d=research/work-items/RE-004-node115-fee-tier-selection-115/refresh-worker
python3 "$d/replay.py" | diff - "$d/cases.txt"
CARGO_TARGET_DIR=work/fee/build cargo test --locked --offline --manifest-path src/node115-fees/Cargo.toml
```

## Evidence

Change types: non-ui

Runtime logs: cases.txt (ELF VA FDE bounds, raw slices, stops, calls and mutations), offline.log (Cargo summaries and digest).

Proof of change: refresh-inputs assumed R13. The replay now starts with
RBX and driver locals at 0x54c7e0c, follows both direct calls at
0x54c7e6c and 0x5b33e02 and recovers the double indirection through
worker frame +0x148 to R13. The local pool lookup at 0x5b33da6 is
stubbed with a non-null context and explicit +0x208 budget. For minimum
one, two rows with budget one reach 0x5b35cac, four with zero budget
stay local. Empty input reaches 0x5b35cb1.

At 0x5b35b43 RDX carries 20 bytes from row +72 and a pointer at +24 to
row +8. The caller advances 96 bytes. Tests check argument forwarding
and grouping. Log columns are count, index, address, date, denominator,
optional supply and retained length. Selector return lengths 2,0,1,0
and vector growth are fixtures. The worker drops empty vectors and
stores owner plus vector in 48 bytes at 0x5b35a80 before 0x5b35c0e.

## Implementation and comparison

src/node115-fees/src/selection/driver.rs now feeds the existing triplet
selector from one unsplit slice. tests/refresh_worker.rs uses a changed
sub-account and master, excluded address, changed master and unchanged
master. The snapshot remains immutable. The extra pointer is opaque.

Test results: 181 tests passed. Twelve dispatch cases including three
split stops, 15 observed selector calls. Three byte mutations shift
the address, its last four bytes or the volume reference. Initial fixture
incorrectly mapped present zero to 99, caught by Rust and corrected.

## Results and limitations

No claim for split/merge, TLS, allocation, invalid vector metadata,
selector body equivalence, compiled windows, masks, relocation or gate.
Next check both maker lanes across adjacent cutoffs inside 0x54c2af0.
