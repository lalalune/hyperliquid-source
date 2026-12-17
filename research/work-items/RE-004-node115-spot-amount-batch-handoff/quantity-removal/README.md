# RE-004 #3908 — which quantity survives a terminal signal?

Assets, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 9fc9f704b6c6b660eef8b56394129a611cf9f1fa. Independent MIT Rust in
src/node115-spot-scalar-conversions/src/lib.rs.

## Reproduce

From repository root run both scripts with bash in this directory
(use their repository-relative paths). replay.sh generates offline.log,
controls.sh generates controls.log. Linux x86-64, default linker,
versions, input and source hashes in offline.log. Synthetic inputs only.

## Evidence

Change types: non-ui
Proof of change: base stops at the signal. remove_side_two mutates the
resolved ring and returns the view input or the error code.
Test results: 4096 cases each at opt 0 and 3 plus six Cargo tests.
Runtime logs: offline.log and controls.log.

ELF VAs, text offset VA minus 4096. FDEs and raw ranges in offline.log.
0x2d31455 forwards account and key to 0x2d32af0, which calls 0x2d2d020
before touching the signal data. Condition on [rsp+40] == 2 after
0x2d2f510 and a resolved account at 0x2d2d1df with ring storage.
0x2d2d210 uses the existing split search. On a hit, slot stride 112,
byte +42 saved separately. At 0x2d2d2cc unsigned tail >= index shifts
the prefix right and advances head, including ties. Otherwise shift
the suffix left. Model 0x24da590 as circular memmove in records from
rdx to rcx for r8 slots (stride and memmove relocation in dump).
Length falls before testing the saved byte. Value +34 equal to 2
reaches the same 0xd4 exit as a miss even after deletion. Treat this
as a corruption control, with no claim of reachability on valid input.

## Implementation and comparison

Seed 3908. Static decoded search and address calculation, symbolic
copy propagation and manual circular movement projection. Compare
all retained bytes, split length and result. Success returns tag 0,
side 1 and the entire value at +16, selecting 0x2a81550 at 0x2d32c50.
Empty success branches to account cleanup at 0x2d2d743, assumed
successful for result projection. 398 cleanup requests, 1525 misses,
821 post-delete errors. Opposite tie choice changes 56 splits.
Base cannot compile the new driver. Shifting the niche check to +35
diverges at output byte 13309.

## Results and limitations

No masks, compiled placement or gate requested. Outer store mutation,
first-store selection, tree demotion, formatting, allocation and
unwinding remain open. Next trace the nonterminal queue at 0x24b96e0.
