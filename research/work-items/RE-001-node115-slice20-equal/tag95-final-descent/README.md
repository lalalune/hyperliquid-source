# RE-010 #3914 — Final right iterator after left exhaustion

Linux x86-64 node #115 l1-shared
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 6f4c5183de0d0cd6555363cb39df9d6193a3db2c. MIT.

## Evidence

Change types: non-ui

Proof of change: tag95-native-edges and tag95-order-edges compared
the last 64 bytes. Here the comparison extends backwards from there
through the final cursor decision and shared returns. From root run
`bash research/work-items/RE-001-node115-slice20-equal/tag95-final-descent/check.sh`.
Runtime logs: offline.log records tools, two optimized builds of the
native Rust module plus the sibling order probe, SHA-256s, FDEs,
direct callers, VA and section-relative bytes. Static only. Text file
offsets subtract 4096. No extra dependencies beyond sysroot and the
existing Capstone installation.

## Implementation and comparison

Compare [0x4e5655c,0x4e56653) to same +0x515..0x613 and
[0x4e5cb54,0x4e5cc54) to order +0x560..0x663. Remove three NOPs
per image, resolve branches to instruction indices or the last two
error entries, compare every mnemonic and operand. No byte masks.
The 8 and 5 earlier jumps land at corresponding indices in order.
Their incoming values are assumptions. The shared pops restore the
same physical registers and are compared literally.

Equality maps target RDI to compiler RDX and target RDX to RSI for
the scalar remainder count. The eight consecutive +0x140 loads use
RDX as a temporary in the target. The first reads RDI, seven results
flow only into the next address, and the eighth restores RDI as the
cursor. No intervening branch or other consumer. Compiler RDX carries
all eight. The next iteration or length read needs only that cursor,
with no further use of the temporary before return or panic. The
seven extra compiler bytes here are entirely alignment at +0x538.

Ordering exchanges R12 and R15 through the computation. Using R12 as
base requires a SIB byte on five loads, including parent and index.
Eight fewer target padding bytes leave the target three bytes shorter
in this region. Both paths use low three height bits for scalar descent,
then batches of eight, then a zero index. An exhausted node walks
parents using unsigned 16-bit index and length at +0x13c and +0x13e.

Test results: both builds agree. Equality matches 40/62 encodings,
62/62 decoded operations and 16 jumps. Ordering matches 30/62
encodings, 62/62 operations and 15 jumps. Inverting each internal
conditional opcode and flipping each encoded non-padding memory
displacement separately distinguished 24 and 25 mutants respectively.
The full equality and order bodies remain 80 and 81 bytes short.
No registration, gate, call implementation or whole-body proof.
Next isolate the earlier loop branches that account for the excess.
