# RE-012 #3911 | Who owns the selected body during a suspended send?

Transport, Linux x86-64 #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base aaa7b2db78d1ba01e9f0fcfe062772a7229f915f, MIT Rust in
src/node115-owned-frame-send/lib.rs with unchanged Cargo.lock.

## Reproduce

From the repository root, Rust 1.95.0 and Python/Capstone/GNU readelf
versions in the logs. Only the independent Rust runs.

```sh
d=research/work-items/RE-012-node115-owned-frame-send/pending-body
python3 "$d/static.py"
bash "$d/check.sh"
bash "$d/control.sh"
make verify catalogue-check
```

## Evidence

static.log covers selected ELF VAs (text file offset VA minus 4096)
inside three readelf FDEs. The wrapper calls the body at 0x5ab6d5e
and its cleanup at 0x5ab6d81 and 0x5ab6dd1. Raw selection installs
the high bit at 0x5ab5d84. Compressed selection rejoins at 0x5ab5f81
with the allocation triple at +0x40 and marker one. The second
allocation at +0x58 holds the combined wire bytes. Both terminal
paths at 0x5ab6af1 and 0x5ab6b36 release wire before positive-capacity
body. Pending sets +0x2e1 to three and jumps past both releases.

The complete cleanup FDE 0x5a59590..0x5a59630 tests that same state,
calls nested cleanup 0x5a47700, then handles wire and body. NEG overflows
on the borrowed sentinel and clears carry for zero. Both skip body
release. The landing pad also checks wire before body. All seven
release edges resolve through 0x64df4a0 to 0x635de30. Nine mutated
operands fail. This independently checks the relevant edges from
RE-012-node115-chunk-write, whose cleanup comparison is already registered.

## Implementation and results

The prepared sender previously had only a borrowed input and one wire
owner. from_selected takes the resized Vec for compressed input and
uses Rust field order inside one optional owner for terminal release
or cancellation by drop. The raw slice remains caller owned. The
existing explicit-marker API is unchanged. probe.rs observes addresses
via a single-threaded System allocator wrapper. A two-byte write
then WouldBlock holds both allocations. Exit 0 is broken pipe, 1
success, 2 zero progress and 3 cancellation. Release tags 1 and 2
mean wire and body. tests.log (checkout prefix redacted) shows 8/8
probes and five existing tests per debug/release build. control.log
shows the missing base API and detects premature and reversed release.

Host WouldBlock and cancellation are logical adapters. No target execution,
allocator ABI, nested timeout destruction, native unwind equivalence,
code comparison, masks or new gate. Next connect the codec selection
to the resumable sender and verify the actual compressed wire.
