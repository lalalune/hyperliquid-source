# RE-010 #3914 paired event record discriminator

Component l1-shared, Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 7f21f18d2f99514a8d8d5c84635931ecb883bada. The parent packet began at
the selector with two independent arithmetic operands. This extends the
analysis back to function entry on ordinary control flow and reconstructs
the record projection and companion flag in src/node115-event-context-id/paired.rs.
The crate's integration tests include this module directly. No production
caller integration or Cargo dependency change.

## Reproduce

From repository root on Linux x86-64 run
`bash research/work-items/RE-010-node115-part-l1-shared-02-proof/record-selector/replay.sh`.
Use normal Python assertions. See offline.log for tool versions, input
hashes, raw instructions changing tracked values, selector registers,
caller and call VAs, FDE and CFG counts, mutations and offline test output.
No captured code runs. The parent verify.py checks actual .eh_frame
bounds and both local call blocks. All addresses are ELF VAs, with
.text file offsets VA minus 4096.

## Evidence

Change types: non-ui

Proof of change: Across [0x23e88a0,0x23ea307), [0x23ea310,0x23ebe9f),
[0x58fabd0,0x58fc76e), [0x58fc770,0x58fe4cb), [0x58fe4d0,0x590006e)
and [0x5900070,0x5901dcb), the six selector LEAs combine a constant
H = 2^63 with a qword loaded at offset zero through entry R8. The
alternative third word comes from the same argument at +0x58. Entry
R9 supplies the state pointer. For example 0x23e88b4 saves R8 in R14,
0x23e8a6e loads [R14], and 0x23e8e95 loads H in RDX. The spill at
0x23e8eed feeds 0x23e8f6b before the LEA at 0x23e8f70. Another path
loads H at 0x23ea003. The loaded branch reads [R14+0x58] at 0x23e90b6.
The mode offsets distinguish the two layouts
(+0xb9a or +0x170a). State dword 1 enables calls to 0x421dc00 with
state +0x28, +8 and the selected extra. Other tags write 32 zero bytes
when selected.

Runtime logs: [offline.log](offline.log) records a forward intersection
of tracked register and stack origins over direct branches and fallthrough
from each entry. Calls kill caller-saved registers. Loads track field
origins at read time. Assumptions include standard SysV preservation,
fixed post-prologue stack slots, no hidden alias writes to spills, and
normal returns. Exceptional entries, feasibility of individual paths and
record mutation by helpers are outside this analysis.

## Implementation and comparison

The sign broadcast masks H + kind + 1 modulo 2^64. Below H the mask
is zero. At H the sum wraps to 1. Above H the low result ranges from
2 to H. Thus the only forced-zero third argument occurs at H. Larger
values bypass the write. The companion flag is clear only below H.
The new Rust function reads little-endian prefixes and returns that flag
and an optional identifier. Names are inferred and field extents are
minimum readable prefixes. No claim about source types.

Test results: 13 tests passed per profile (dev and release), including
960 new cases from 20 prior callee vectors, two layouts, four state tags
and six discriminator boundaries. Forced cases with nonzero original
third input use the parent model for the zero-input comparison. Twelve
negative runs separately altered H and redirected the +0x58 load in
each body. All lost the required provenance and failed as expected.

## Results and limitations

6/6 paired selectors traced, 12/12 local calls rechecked. No compiler
byte comparison, masking, registration or gate requested. Other callers,
helper identity, unwind behavior and whole-component identity remain open.
Next trace the consumers of the companion and presence flags after each join.
