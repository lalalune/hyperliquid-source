# RE-010 #3914 · AgentTracker reverse map ingestion

l1-shared, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Working revision 5ff315ec52356f879ce7de11761171690ea8542b.
Run from repository root with the pinned ELF and offline crates.

    bash research/work-items/RE-004-node115-nonce-key-decode/reverse-map/replay.sh

## Static evidence

offline.log records versions, source and lock hashes, six full FDE hashes,
selected instructions and bytes. Addresses are ELF VAs, text file offsets
subtract 4096. The tracker-fields and positional-parent packets identify
agent_to_user. Both 0x1ed176a and 0x1ed236a call 0x1e30f40. The guarded
array passes to 0x2b5c3e0, which iterates 0x1dd99b0. Both members call
0x1e3e180 with a 20-byte destination. After close at 0x1dd9b43 the body
failure flag takes precedence. Success writes tag bytes 00 01, then
the first address at +2 and the second at +22.

The loop unpacks those bytes through RBX (rsp+0x72), passing RDX
(rsp+0x5c) and RCX (rsp+0xb6) to 0x2b6baf0. This copies the first
address into the RCX slice for 0x26f5330 and forwards the second via R8.
The candidate index scales by 48. Two equality masks cover [8,24) and
[24,28). MOVD clears the high lanes, PAND combines both comparisons
and PMOVMSKB must yield 65535. A miss appends hash, agent and user,
increments length and clears CL. A hit exchanges bytes [28,48) and
sets CL. The tag at result+8 controls 0x2b5c517. A hit builds the
13-byte duplicate key error. The replaced value cannot escape the
failed decode.

## Implementation and checks

Previously the sibling callback supplied this required map. The new
sequence/pending/reverse.rs reuses pair and read_key, keeps ordered
rows and checks agent uniqueness after pair completion. read_linked
decodes the reverse map together with nonce sets and pending clocks.
The two remaining sibling fields use synthetic zero stand-ins.
Both profiles passed 24 tests. The removal-clock replay still agrees
on 29,342 cases. The new release probe agreed on 20,496 complete
parents including every byte value at every agent and user position,
prefix and whitespace aliases, reversed insertion order, malformed
second fields and broken closes. Comparing only the first 16 or last
four bytes, comparing users instead, or allowing replacement changes
2,040, 8,160, 20,400 and 10,280 results respectively.

Only independent Rust runs. The comparison uses a static oracle, with
no normalization or byte placement. Native hash construction, table
growth, allocation failures, cleanup, exact error objects and runtime
equivalence remain open. No gate requested. Next resolve the main
agent value called at 0x1dd6bae through 0x1f5c340.
