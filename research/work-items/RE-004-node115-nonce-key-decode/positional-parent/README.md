# RE-010 #3914 · L1 positional parent around the nonce collection

Component l1-shared. Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 133e3d697256416006e10e583d9d293ae14648cb.
From repository root run
`bash research/work-items/RE-004-node115-nonce-key-decode/positional-parent/replay.sh`.
Only rebuilt Rust runs. The positional-nonce replay supplies the lookahead
and array paths and fresh readelf FDEs. offline.log includes tool versions,
source and lock hashes, selected instructions from 0x1ed1180..0x1ed3f0e
and complete close helper disassembly at 0x1d77cf0..0x1d77df0. All addresses
are ELF VAs (.text file offset equals VA minus 4096).

## Observations

The '[' branch at 0x1ed1221 enters a mode-dependent depth guard. For mode
zero, depth zero takes the checked failure edge and decrement to zero reaches
error 24. The descriptor uses one reader across all five lookaheads.
check.py pairs each direct value call with exactly one named value call
in the same FDE by decoded rel32 destination. Slot 3 uses 0x1e2e860.

At end, slots 0 and 2 pass lengths 0 and 2 to 0x2cf1300. Slot 1 defaults
via 0x1ed22b0, so one value still fails at length 2. Slots 3 and 4 build
defaults on end. A fifth value joins its default at 0x1ed2f93. Assembly
of the result reaches 0x1ed1b47 where guarded depth is restored before
0x1d77cf0. This helper consumes a close and distinguishes EOF (2), comma
then whitespace then close (21), and extra input including comma then EOF
(22). On the 2^63 body sentinel, the nonzero close error is dropped and
the original error restored to r15. Otherwise close failure drops the
constructed value at 0x1ed210b. The projection preserves error priority.

## Implementation and comparison

Before this change the positional reader required three prior successes
and left the fifth field and parent close unchecked. In
src/node115-nonce-key-decode/sequence.rs read_positional_parent now drives
all five slots, calling supplied sibling readers and the actual Rust nonce
decoder. The outer opener is shared. The release probe uses single ASCII
slot digits as successful sibling stand-ins and X for failure. Ten arity
and failure traces agree with the observed paths. All 65536 byte pairs
after the fifth value before a fixed close and all 65536 mode/depth pairs
on a five-field empty nonce fixture match the static projections. Collapsing
trailing commas changes nine outcomes. Ignoring nested depth changes one.
Success tags are hexadecimal lengths. Sixteen debug and release tests,
Clippy and formatting pass including nonempty records and suffix handling.

## Limits

Assumes normal helper returns, allocation and correct sibling consumption.
Only the nonce result is retained. No sibling payload semantics, TLS/hash
state, native error cursor, cleanup ABI, two-build byte comparison, masks,
window registration or gate claimed. Next trace the fifth decoder
0x1e33cd0 through named call 0x1ed1877 to identify its concrete field and
decide whether an established sibling implementation can be connected.
