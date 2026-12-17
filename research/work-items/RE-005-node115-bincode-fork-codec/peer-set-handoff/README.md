# RE-005 | From the gossip response decoder to the address set

Serialization fork, Linux x86-64 #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Working base c59f39a2a9de4910a8f8540363add4969ab8254f.

## Evidence

Change types: non-ui
Test results: 51 passed in each of dev and release on Rust 1.95.0.
Proof of change: src/bincode-fork/src/de.rs retains GossipResponseWire
and adds GossipResponse. The scout-28-plain input previously exposed
three rows. The caller now sees two in key order, with the last flag
and value for 01020304. The prefix still costs 51 with peak 84.
Runtime logs: static.log and check.log, offline only.

## Reproduce

From repository root, run both commands with GNU binutils, Python 3,
the pinned compiler and hydrated ELF. Tool versions and hashes in check.log.

    bash research/work-items/RE-005-node115-bincode-fork-codec/peer-set-handoff/static.sh
    bash research/work-items/RE-005-node115-bincode-fork-codec/peer-set-handoff/check.sh

## Observed ELF virtual addresses

At 5aac901 the tag-one arm calls 4de6210. After 58251a0 only AL=12
(hex) reaches the vector fields. Below two rows control goes straight
to 4de625b. Counts 2..20 call 53ef680 with offset 1. Unsigned swapped
dword comparison skips equal keys at 53ef6df and shifts only strictly
smaller keys at 53ef730. Stride is 24. For longer input, both wrappers
call via 64e8678 relocated to 4f3a610. See RE-012-node115-peers-response-set
TIES.md for the long-sort stability inference. At 4de6340 the first equal
pair swaps all 24 bytes and loses one count. Later ties at 4de6396 swap
the incoming row into the last kept slot. Distinct rows advance RCX.
At 4de63cd unsigned RCX <= 64 selects a zero-head collection and
580bbf0 with minimum zero. Above that, 515d170 receives an iterator
ending at base+24*RCX, re-sorts and calls 4cbd730. Its short sort also
calls 53ef680. Its long sort uses a distinct 64e52d8 slot.

## Implementation and comparison

src/bincode-fork/src/peers.rs uses stable sort, swap on deduplication,
VecDeque shrink and BTreeMap collection as logical reconstructions.
compare.rs independently checks ordered contents, storage, charge and
suffix against RE-012 decode_payload for 144 small and 34 tree results
plus rejection agreement for 10 errors. Only complete plain frames
within 10000 bytes beginning with canonical tag one are selected.
Removing replacement fails the duplicate control. The byte control
flips bit zero. Both failures are expected.

Two standalone optimized builds with link-dead-code retain the variable
sort offset and produce identical objects. check.log ends with compiler
hex and two JSON placement candidates for the same core dependency
selected by the from_wire relocation. Both full FDEs match 188/188
without masks or body relocations. These are dependency bytes only.
The native wrappers, long sort, allocator, tree layout and unwind paths
remain unmatched. No full gate requested. Next compare the actual
small collection shrink helper and its allocation branches.
