# RE-005 #3912 Borrowed broadcaster variant placement

Action-wire, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Initial base 37e190d5a0ac58e342f61174363a6b86a0d779c8.
Replayed on 9d65ac17f56fd03d0b03441c54e71e772bbdfe9e.
Independent MIT Rust projection in variant.rs using src/action-wire.

## Reproduce

From the repository root on Linux x86-64 with Python assertions enabled
run `bash research/work-items/RE-005-node115-delayed-action-wire/broadcaster-variant-placement/test.sh`.
tests.log records tools, lock and source hashes, relocations, disassembly
and results. Only the local check executable runs. The linked comparison
objects and target are read as data.

## Evidence

Change types: non-ui

Proof of change: the prior broadcaster-call-placement comparison stopped
at the tail jump at ELF VA 0x282f5ac. compare.py validates that jump and
the entire destination FDE [0x22ec540,0x22ec62a). The raw target body,
helper FDEs and outer call traces are regenerated and diffed against
../broadcaster-nested-errors/target.log. A byte tag at +0 selects the
address path for 1 and Evm otherwise. Valid inputs here use only 0 and 1.
Both branches pass 1 to map, then a variant name to key. Map failures
read a stack pair, key failures use registers. Each returns the same
three-word error format. Success forwards +1 to either the 20-byte
address writer with type name Address or the 32-byte Evm writer.

Runtime logs: enum.diff recovers the exploratory Rust enum projection.
enum.log shows its 220-byte extent. The explicit native view and direct
early returns with ordinary -O give 211 bytes (tests.log), merging errors.
Disabling LLVM simplifycfg common sinking preserves both exits. This
choice reproduces codegen and does not identify original build flags.
initial.ld used object-only literal names with the combined build.
initial.log retains that failure at displacement offsets 0x35, 0x4f,
0x85. layout.ld places the actual three Rust literal sections and four
helper sections. GNU ld resolves all nine references without byte edits.

Test results: two fresh combined builds match 234/234 placed bytes each,
zero masks. Unlinked objects differ. All 234 single-byte corruptions
and seven independently shifted destinations fail equality. Each local
check feeds the compiled variant from the actual delayed record writer,
checking 32 full envelopes, 32 outer name failures and 192 failures
inside the variant against the static trace. Only defined status words
are compared. The failure selector and reserved padding model the harness.

## Limits and handoff

result.json proposes one first-party action-wire registration. It gives
compiler hex before and after placement, source hash and body-relative
displacement offsets. The three data references match contents. All six
calls land on verified starts, but the four helper bodies implement only
the exercised behavior and remain unmatched. No new credit for the
caller, helpers, whole binary, runtime behavior or full gate. Next isolate
the Address helper at 0x2277b70 including its alternate _ExtStruct path.
