# RE-008 · Does the common attachment byte reader match 0x5824b60?

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `043140db1f03cf49f10d462436a5f385ad28abb3` with the local RE-008
[attachment packet](../RE-008-node115-consensus-attachment-reader/README.md).
Addresses are ELF virtual addresses before PIE relocation.

## Evidence

Change types: non-ui

Test results: [Offline transcript](validation.txt). The original
[cases](../RE-008-node115-consensus-attachment-reader/cases.rs) pass all
24,448 prefix and budget combinations, all raw byte values and six bulk
lengths. A callback that would panic on invocation checks bulk dispatch.

Proof of change: [Raw object section](bodies.bin) and [records](records.json)
for the full 249-byte function. The [previous result](../RE-008-node115-consensus-attachment-reader/records.json)
retains the 248-byte candidate. The new build uses the identical
[Rust source](../RE-008-node115-consensus-attachment-reader/attach.rs)
and tests. Four codegen units with MIR optimization level 1, ThinLTO,
PIE, checked arithmetic and SLP disabled reproduce both the caller
and byte callback as well as this reader. The flags describe the
comparison only.

Runtime logs: [validation.txt](validation.txt). Run
`python3 -B research/work-items/RE-008-node115-consensus-blob-reader/replay_blob.py`
with the prior offline allocator lock and bincode 2.0.1 cache. The replay
reads the test executable's saved object files and only runs independent
Rust code. All captured bytes are read statically.

## Code and relocation evidence

The calls at 0x4e04e90 + 0x64 and 0x4e05f10 + 0x19 both supply
0x5b56950 in RDX. The reader decodes a length at +0x19. The addition
at +0x36 checks carry before storing the new charge at +0x3f. The
comparison at +0x43 can fail after the store. The short input path
at +0x7d returns the invalid-length error before allocation. The
code at +0xbc loads the source pointer and +0xc0 computes the next
cursor before the copy. The stores at +0xd0 and +0xd4 advance the
input by the decoded length.

236 of 249 raw bytes match. The only relocation fields start at +0x1a,
+0x92, +0xa8 and +0xcc. All are four bytes with addend −4. The direct
call resolves to 0x5821250. Slots 0x64df498 and 0x64df598 resolve to
0x141e264 and 0x6355900. The memcpy slot at 0x64df508 has a GLOB_DAT
import. After these bindings every byte matches. Changed opcode and
displacement controls fail the full comparison. There are no vtable
references here.

This body is nested below the attachment row. Direct reference counts
are unchanged. The local integer reader remains 226 bytes versus 229
in #115, with the earlier registered integer implementation checked
separately. The other caller's complete body and the two enclosing
vector specializations remain open, including their cleanup edges.
No linked-image or original build equivalence is claimed.
