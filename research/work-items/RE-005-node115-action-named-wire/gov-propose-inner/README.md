# RE-005 #3912 GovPropose inner writer failures

Action-wire, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source base 4f675e344e2979ee71d16a254ef355a2324ff31b. Static observation and
independent Rust implementation. No node execution.

## Reproduce

From repository root run
`bash research/work-items/RE-005-node115-action-named-wire/gov-propose-inner/test.sh`.
tests.log records the versions, source and lock hashes and offline builds,
with checkout prefix removed. The probe uses the existing RE-015 static
instruction evaluator, exact reserve and memcpy models, and synthetic
type and govPropose arguments. It checks saved registers, return pointer,
serializer storage and unchanged inputs. No target files are modified.

## Evidence

target.log lists ELF VA FDE starts, exclusive ends, sizes and SHA-256.
See ../gov-propose-call-order/caller.asm for the outer body. The new call rows
show 12 bytes at each inner string or unsigned call. The nonzero chain ID
reaches 0x26313f4 under 0x2407e84. Zero writes the fixstr a3307830
for 0x0 inline at 0x2631382 and 0x26313a4..0x26313af. Category at
0x2407f92 also bypasses both inner helpers. The subsequent 0x2407fb3
enters [0x2459630,0x24596b5). In map mode 0x245965d writes the nonce key
before 0x2459673 writes the integer. Failure at the latter retains six
extra bytes a56e6f6e6365. Both error branches converge on the outer
three-word copy at 0x2407fe4.

Wire rows give map flag, case index and full prefixed buffer. Stop rows
give one-based call, surviving byte count, argument (s hex or u decimal)
and raw error triple. The probe substitutes a two-word helper failure
and checks the resulting tag and both words. Three in-memory controls
change the nonce offset and both helper result branches individually.

## Implementation and comparison

Previously UserSignedAction::encode discarded its local buffer on error.
The prior direct-call probe stopped outside the nonce wrapper. Now
src/action-wire/src/user/msgpack/governance.rs threads the caller's buffer
through a fallible value writer. The ordinary encoder uses the same path
and existing field order and scalar encoders. tests/governance.rs checks
20/20 complete wires and 128/128 first failures per profile including
exact arguments, prefix, stop count and opaque Rust error. The static
success cases run with zero and 1024 spare bytes, across all unsigned
widths, short and long chain IDs, both modes and 31/32-byte titles.

## Results and limitations

Synthetic failure injection establishes propagation. Native error layout,
allocation failure and unwind are outside the Rust claim. No machine-code
comparison, normalization, registration or gate requested. Next compare
GovVote's fixed-width ID, choice and direct nonce calls at 0x24119f0.
