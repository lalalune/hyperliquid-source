# RE-008 #3928 · Extending delegation locks during a vote

Staking. Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 0c6e1315a4. All intervals are half-open ELF VAs. Static analysis only.

## Question

Can the voting caller retain its match with a concrete lock implementation,
including mutable iteration over the small and large maps?

[Batch 18](../RE-008-node115-staking-identity-batch-18/) used a 64-byte opaque
delegations field and a black_box method. This build replaces both in memory.
It keeps the original MIT voting code, its real ring/tree operations, allocator
declarations and external delegated-total contract. The latter goes through
0x64e7980 to 0x4221a90. The lock update, its user search and its iterator
are compiled together with the vote. No target body is a compiler input.

## Evidence

The only direct E8/E9 candidate in .text for [0x4221ca0, 0x4221f3c) is
0x3c3423d within [0x3c33f10, 0x3c348ae). The scan cannot exclude indirect
calls. The caller copies 12 bytes from proposal +0x58 at 0x3c34203 and
20 bytes from the user at 0x3c3421c. The pointers go in RDX and RSI.
The linked E8 operand agrees with the compiler's PLT32 to staking::extend.

The update tests the outer map tag by NEG overflow at 0x4221cc1. The tree
path uses 20-byte memcmp at 0x4221d31, key base +0x168 and a 32-byte value
stride. The ring calls 0x4551930 at 0x4221d91 and computes base + 56*i + 24.
A missed search exits. The selected inner map gives a 72-byte iterator at
RSP+0x40. Ring element addresses scale by 48 at 0x4221e39.
Calls at 0x4221ea7 and 0x4221edf both lead to 0x4505a10. A null RAX exits.

At 0x4221ee9 the old value comes from RDX+8 and RDX+16. At 0x4221ef9
CMP/SETL compares the requested first word as signed. Equal first words
reach CMP/SETB at 0x4221f00 and a final unsigned CMP/JB at 0x4221f0e
breaks ties. A smaller request selects the old address at 0x4221ec0.
Otherwise control reaches 0x4221ec3 with the request address. The stores at
0x4221ed6 and 0x4221ed9 replace twelve bytes starting at value +8.
census.json includes independent instruction traces for the decision in
both builds of interest (native and Rust). order() checks operand widths,
branches and destinations, and rejects SETB substituted for SETL.

**Inference.** The operation is a lexicographic maximum for every delegation
of the requested user. Day, seconds and fraction follow the existing Moment
model. Calendar encoding, any validity restrictions and the opaque trailing
32 bytes of Delegations are outside this proof. The first eight bytes of
Delegation are preserved and named wei following the delegated-total packet.

## Implementation and comparison

rows.rs adapts the mutable iterator pattern from
[the L1Map iterator packet](../RE-001-i3906-foundation-l1map-iter-wave1/).
layout.rs and locks.rs implement the nested state and update. A free function
in the staking module preserves both argument copies at the vote call.
An exploratory same-module method let the compiler reuse the user pointer
and yielded a 2387-byte vote. The separated build matches all 2462 bytes
after placement. Independent types with the same layout remain possible.

| Complete FDE | Role | Raw equal | Placed | Fields |
|---|---|---:|---:|---:|
| 0x3c33f10 | vote | 2381 | 2462 | 22 |
| 0x4551930 | user search | 435 | 455 | 5 |
| 0x4505a10 | mutable iterator | 565 | 581 | 4 |
| 0x455ba20 | proposal search | 489 | 509 | 5 |
| 0x4557170 | vote search, two compiler symbols | 472 | 492 | 5 |
| 0x4556850 | account search | 489 | 509 | 5 |
| 0x392f690 | tree drop | 135 | 139 | 1 |
| 0x370a660 | tree insert entry | 306 | 330 | 6 |

Eight distinct already registered matches in 13 target bodies examined.
Zero new matched windows. Both vote search symbols must match the same
target. Each matched field is a compiler PC32, PLT32 or GOTPCREL with zero
input and addend -4. census.json gives offset, type, symbol and destination.
Placement uses S+A-P with slot addresses for GOTPCREL. All 53 destinations
are tested at +1 and all 5477 bytes individually corrupted. The voter and
iterator have respectively 36 and 16 matching LSDA bytes and four extra
trailing DW_CFA_nop bytes in each object FDE. The remaining six have the
same CFI with no LSDA. The verifier checks FDE links, CIE, personality slot,
memcmp binding and the iterator's two navigate.rs locations (560:47 and
173:36). The voting panic has the target text and Location verified by
the earlier packet. This build's probe.rs source location differs.

**Unmatched.** bodies.bin preserves the entire 667-byte rustc update
against 668 target bytes. There is no aligned score or shared mask. The
candidate reloads the deadline into RBX before constructing the iterator
and reads its three words after the first successful step. The target
spills the pointer at RSP and reads all three before the first call. Stack
slots, iterator initialization and epilogue CFI differ. Other unmatched
source/target sizes are 657/673 at 0x3da9870, 958/938 at 0x3908d80,
418/412 at 0x388a130 and 260/261 at 0x454c990. Both extents and compiler
relocations are retained separately for each. Tree drop places even
though its dying_next callee differs. Additional helper bodies, external
bindings, data, original type names and whole-component identity remain open.

## Reproduce

Run from repository root on Linux x86-64 with Python 3.12.3, pyelftools
0.33, Capstone 5.0.7 and rustc 1.95.0 (59807616e). census.py records the
full command in FLAGS and builds twice under work/ with ThinLTO, 16 codegen
units, overflow checks and no final link. The boundary executable uses the
system allocator and omits voting and external calls. Only this Rust test
runs. Add --write to regenerate the binary and JSON.

~~~sh
p=research/work-items/RE-008-staking-vote-locks-4221ca0
elf=artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x3c33f10 --stop-address=0x3c348ae "$elf"
objdump -d -Mintel --start-address=0x4221ca0 --stop-address=0x4221f3c "$elf"
python3 -B "$p/census.py" >work/lock-replay.log
cmp "$p/offline.log" work/lock-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
~~~

check.rs exercises all four ring/tree combinations, wrapped rings, empty
inner maps, absent and adjacent users, signed date changes, equal deadlines,
fractional ties and repeated requests. The 128-row ring stresses iteration
outside normal promotion thresholds. Replacing max with min leaves the
caller and iterator unchanged but yields a 699-byte update. Widening the
amount keeps the caller and update length but changes the iterator to 592
bytes. Caller equality alone therefore cannot distinguish these controls.

Next isolate the deadline load motion across the first iterator call and
compare a separately instantiated values_mut adapter. No gate change.
