# RE-010 #3914 · Erase directly from a decoded AgentTracker

l1-shared, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 8feaaa3753a7f7107fb60f432ebcd3284c22a980. From repository root run
`bash research/work-items/RE-001-node115-agent-erase-source/decoded-tracker/replay.sh`.
offline.log includes tool versions, source and lock hashes, FDE, raw
instructions and deterministic test results. Only reconstructed code runs.

## Evidence

Previously erase required a separate State with opaque agent tails.
The optional tracker feature in src/node115-agent-erase-state uses the
existing nonce decoder's tuple feature. Its erase_decoded consumes a
mutable borrow of the returned Tracker. Both erase APIs share first
exact name selection. The decoder checks unique owners. This permits
in-place updates preserving other rows, their order and decoded expiry.

The sibling RE-004-node115-nonce-key-decode/tracker-transfer trace
establishes extra and pending offsets 0x48 and 0x120. The extra-list
packet locates a 20-byte address at +36 within 56-byte agent rows.
At ELF VAs 0x3be7a65 and 0x3be7d78 the erase path uses those two map
offsets. 0x3be7b23 advances 56 bytes. Parent records.json and verify.py
supply the selected branch, helper, data and replacement checks. Replay
compares the original verification.json unchanged before exercising the
join. Status immediates use text file offset VA minus 4096. Duration
uses the little-endian double at file offset 0x458e08.

## Comparison

Python generates both wire forms for owner differences in each of
20 bytes, four name strings including embedded NUL and distinct Unicode
spellings, three dates and five clock boundaries. The oracle uses
calendar ordinals, the target duration and the verified leap adjustment.
The release probe compares all decoded fields against independently
constructed post-state inputs and reports status. Both sides use the
same decoder, so shared decoding errors may escape. The positional
physical trace does not establish the named path layout independently.

4,800 hits and 4,800 misses agreed. The probe rejected skipped owner
creation, removing the last match, retaining prior pending data and
appending to it. Default tests and both profiles with tracker passed,
including the old 4,000-action reference and new sequential test.
The parent manifest tracks replayed live files. Historical versions
remain at the base above. No native table, dispatch reachability,
runtime, codegen match, mask, registration or gate claim. Next trace
the erase caller's state base and argument construction.
