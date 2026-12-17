# RE-009 #3923 abci history split call comparison

Linux x86-64 node #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
at base b818f97961e9a32a149684bc70610a0c64dd05db. Static ELF VAs only.

## Evidence and reproduction

Change types: non-ui
Proof of change: ../single-result/static.log left five destination
differences in the 0x5376580 callee. The calls at 0x4de476a and
0x4de487d go to 0x5b7e150, paired with 0x5b8e9b0 in the sibling.
0x4de47d8 and 0x4de48b1 reach 0x5252bc0 paired with 0x52546f0.
0x4de4a49 reaches 0x4df2940 paired with 0x4df36d0. Following all
distinct direct targets recursively adds six further pairs.
Both roots call the *same* split and count routines 0x4ca4580 and
0x4ca3b70. This connects the sibling's leaf and count evidence in
RE-017-node115-tracker-tree-{threshold-split,split-count} to the
vote retention path, including the 72-byte value stride.

Runtime logs: graph.json from repo root, Python 3.12.3 with assertions.
Versions, FDE sizes, full body hashes, differing byte offsets, edge
instructions and slot relocation records are included. Replay with

    d=research/work-items/RE-017-node115-digest-reference-handoff/split-graph
    python3 -B "$d/verify.py" | diff -u "$d/graph.json" -

Test results: 997 instructions over 3986 bytes per side, 184 differing
bytes. All ten FDE pairs decode completely. Internal branches retain
relative offsets. Only rel32 and RIP disp32 fields can differ, with
equal destinations or the explicit direct target pairing. All 95
single-byte mutations rejected (ten entry bytes and 85 references).

## Limits

Native comparisons only. No registration, compiled match or gate.
Four register calls compare by register alone, with nearby loads from
0x64df4a0. No dynamic binding, exception table, allocator or indirect
flow proof. Shared external destinations stop traversal. Next test
independent Rust code generation for the count partition routine.
