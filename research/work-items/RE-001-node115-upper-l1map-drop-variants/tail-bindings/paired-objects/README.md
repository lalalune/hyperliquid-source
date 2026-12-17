# RE-001 · Paired compiler objects for the sixteen lower drop wrappers

Foundation / rust-core. Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Comparison baseline 335e02f5f84752092c47a5ec8a4406d978066219.
All sixteen ranges were absent from that registry. No gate change.

## Question and scope

Can a fresh Rust object yield the exact wrapper block order and a symbol
edge to the appropriate BTreeMap destructor for each held-out range?
The [prior analysis](../README.md) found 15 same-address edges in another
block order and one distinct-address pair. This comparison uses none of
those peers as source bytes. It registers only the wrappers.

The MIT probe models a VecDeque/BTreeMap enum, roots both drop functions
and declares the sized jemalloc ABI for object emission. There is no link
or execution. The representative layouts were selected using the observed
row strides and tree sizes. This is a target-informed comparison. Types,
the original enum, allocator configuration and ownership remain uncertain.

## Result

16 complete FDEs, 652 bytes, 540 raw equal and 112 relocation-only.
All 524 bytes outside the 32 four-byte compiler fields agree. No full
wrapper is raw equal. Only PLT32 at +19 and GOTPCREL at +35 or +39 are
masked. Both use addend -4. The allocator slot is 0x64df4a0. The 11
compiled wrapper symbols bind to 11 distinct child starts. Where a symbol
recurs, both destinations must stay identical. The 453 bytes of bodies.bin
are unedited compiler sections stored once per symbol.

For each wrapper the verifier follows its actual object relocation into
the corresponding tree symbol. Candidate selection requires one unique
parent/child pair among the eleven probes. The three 32-byte layouts give
the same wrapper shape but different tree bodies:

| Wrapper | Layout example | Actual tail | Child bytes | Leaf/internal sizes |
|---|---|---|---:|---|
| 0x2303d10 | [u32; 2], [u8; 21] | 0x2473980 | 829 | 336 / 432 |
| 0x230e5c0 | u64, [u64; 3] | 0x2474870 | 845 | 368 / 464 |
| 0x230e6b0 | [u8; 20], u64 | 0x2474d20 | 845 | 320 / 416 |

The first probe has 29 payload bytes and a 32-byte tuple stride.
Its tree symbol supplies a separate witness for the 829-byte shape.
It does not substitute 0x3937960 for 0x2473980. The edge is decoded from
the target and is not an independent prediction of the link address.

**Child mismatch retained.** Every child has 18 differing bytes outside
six recorded displacement fields. Two adjacent MOV pairs (EAX zero and
RDI from RBX) and one XOR pair (R13D and EAX cleared) occur in reverse
order. The diagnostic checks the original instructions and the six
references. It awards zero additional child bytes. records.json retains
all mismatch offsets and hashes. The next question is whether compiler
scheduling can explain this order without changing source layouts.

## Reproduce

From the repository root with rustc 1.95.0, Linux x86-64 std target,
Python 3.14.5 and Capstone 5.0.7. Tested on macOS arm64.

    make fde-index
    e=research/work-items/RE-001-node115-upper-l1map-drop-variants/tail-bindings/paired-objects
    python3 "$e/check.py" >work/pairs.log
    cmp work/pairs.log "$e/offline.log"
    (cd "$e" && shasum -a 256 -c MANIFEST.sha256)
    python3 tools/byte_window_overlaps.py
    make catalogue-check

The command replays the parent verifier and compiles probe.rs in a fresh
directory using ThinLTO, one CGU, opt-level 3 and overflow checks. The
object reader is from the original upper-half packet. The optional --emit
regenerates the records, source bundle, shard and registry pins. The
verifier rejects an opcode flip, a mutation to either jump displacement,
a damaged child, overlaps and inconsistent symbol reuse. Addresses are
VAs, with .text file offset VA minus 0x1000. No captured code is run.
