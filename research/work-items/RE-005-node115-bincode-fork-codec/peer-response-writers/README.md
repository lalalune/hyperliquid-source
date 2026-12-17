# RE-005 | Gossip address response in both writer passes

Serialization fork, Linux x86-64 #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
on e19a013265f8c978e5ea93cdf8d22cb8589f9330.

## Evidence

Change types: non-ui
Proof of change: src/bincode-fork/src/enc.rs adds the missing Addresses
branch to GossipResponseRef and Encode for PeerSet and Peer. Previously
only the reader could consume these sets.
Test results: 69 passed per profile including tests/peer_writers.rs.
Runtime logs: check.log contains static ELF analysis and offline Rust output.
From repository root run

    bash research/work-items/RE-005-node115-bincode-fork-codec/peer-response-writers/check.sh

Versions, hashes, locked build flags and full selected FDE disassemblies
are recorded in the script and log. Addresses below are ELF VAs in hex.
At 5aaa845 the response loads tag one (45a05c). Subtraction from zero
at 5aaa863 overflows only for the high-bit sentinel, routing that case
to 5200490 and other cases via 5aaa952 to 58272e0. The sizing counterparts
are 52014f0 and 5826f50. All four start with u64 length. The deque
splits at capacity minus head and steps 24 bytes across both spans.
5aaa630 writes zero (459e6c), four raw key bytes, flag at +16, then
u64 at +8. Sizing at 5827054 checks four as a unit then one separately.
The tree descends left (+e8), climbs (+b0) at exhausted slots (+e4/e6),
then descends the next child (+f0 + index*8). 52006b0 selects a key
at +b8 + index*4 and 52006cd scales the value index by 16. Flag at +8
precedes value at +0. This supports ordered BTreeMap iteration using
the peer-set-handoff reader's key interpretation. Non-eight stops traversal.

## Results and limitations

diff.rs compares 164/164 response fixtures against separate varint emission,
checks the existing decoder at its reservation limit, and agrees on
173822/173822 size outcomes and retained counts against checked key
addition and the independent scalar counter. Counts include 64/65,
250/251 and 65535/65536. Headroom sweep stops at 256 rows. Flipping
the expected flag fails as required. Tests also exercise a wrapped deque,
short key destination and duplicate compaction. Overflow and short slices
are Rust error projections. No target execution, allocator, panic, ABI,
relocation or compiled byte equivalence claimed. No masks or gate request.
Next trace the successful client row's trailing attachment writer.
