# RE-004 #3908 — which stored quantities trigger the second dispatch?

Assets, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 617f6409c3198f489f75f72c30588a84aec588c5. MIT Rust in
src/node115-spot-scalar-conversions/src/lib.rs.

## Reproduce

From repository root run
`bash research/work-items/RE-004-node115-spot-amount-batch-handoff/quantity-threshold/replay.sh`.
Tool versions, hashes and disassembly in offline.log. Default linker.
Compile check.rs with the base rlib at opt 0 to reproduce before.log.
Synthetic bytes only, no captured code run.

## Evidence

Change types: non-ui
Proof of change: base stopped before this hit. advance_side_two now
writes both fields and supplies the active argument for either callee.
Runtime logs: offline.log
Test results: 8192/8192 per build at opt 0 and 3 and locked Cargo tests.

Caller 0x2d3042c enters FDE [0x2d30eb0,0x2d3152e). Text file offset
is VA minus 4096. The hit paths merge at 0x2d30fda with R12 pointing
at the value. At 0x2d31338 the resolved timestamp replaces +72..84.
INC and CMOVNE saturate +64 before the unsigned +48 versus +8 test.
Equality branches directly to 0x2d31430. Otherwise +16 / 60.0 goes
through the sign/exponent filter using constants at 0x2d3101b and
0x2d3110e..122. Positive infinity becomes zero. A finite quotient
at or above 2^63 takes the saturating double-plus-one path. The
counter may equal the limit. The signal passes tag 2^63+2 by pointer
to 0x2d32af0. The alternative passes key, time and 20 address bytes
contiguously to 0x24b96e0. Action names are descriptive inferences.

## Implementation and comparison

verify.py decodes the FDE with sibling static_flow, reads the RIP
constants, projects the raw exponent branches, signed CVTT pair and
unsigned comparisons. It compares all 20 stored bytes, active payload
and unchanged neighbors. Seed 3908 covers raw words, adjacent floats,
negative, subnormal and nonfinite values. Control counts in the log
measure changed outcomes under counter wrapping, strict quantity,
strict count and direct positive infinity casting. No byte alignment,
normalization, compiler placement or dependency closure claimed.

## Results and limitations

2546 queue and 5646 signal paths per build. Time resolution supplied
externally. Callee mutations and ownership remain open. No gate request.
Next join the event paths to this second lookup and verify the key.
