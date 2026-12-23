# RE-004 #3913 — owner order and duplicate vectors

Fees, Linux x86-64 #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base 7035b31ead15f7dfdd5f67e4a7e1f86d5338cc62. Static analysis only.

## Reproduce

From the repository root with the tool versions in offline.log

```sh
d=research/work-items/RE-004-node115-fee-tier-selection-115/owner-reduction
python3 -B "$d/replay.py" | diff - "$d/cases.txt"
CARGO_TARGET_DIR=work/fee/build cargo test --locked --offline --manifest-path src/node115-fees/Cargo.toml
```

## Evidence

Change types: non-ui

Runtime logs: cases.txt (ELF VA, FDE bounds, raw bytes, relocation, owner inputs,
retained and released vector indices), offline.log (hashes and Cargo results).

Proof of change: select_batch previously stopped at worker order. The driver
calls 0x4dbfd70 at 0x54c7e7c with the flattened vector in RSI. For lengths
2 through 20 the call at 0x4dbfe41 inserts only strictly smaller keys before
earlier entries. Both comparisons use memcmp at slot 0x64dfb50 with length
20. At 0x4dbfd9c the adjacent-key pass swaps the later vector into the
surviving slot and releases the earlier one. For 3,1,3,2,1,3 the retained
indices are 4,3,5. Empty and singleton bypass the sort.

## Implementation and comparison

src/node115-fees/src/selection/driver.rs implements RefreshGroup::reduce_small.
tests/owner_reduction.rs binds distinct record addresses to original vector
indices. Static x86_115 replay stops at 0x4dbfda1 or before the larger sort
at 0x4dbfe50. It supplies memcmp sign and logs deallocation, and interprets
the two byte-checked PAND instructions locally. Each input owns one record.

Test results: 183 tests passed. 28 compact cases include differences at each
address byte, unsigned order, 20 equal and 20 reversed owners. Length 21
takes the separate path. Reversing JNS or the first equality branch changes
the retained indices. No binary execution.

## Results and limitations

No large-sort, worker flattening, allocator, unwind, compiled match, masks,
helper closure or gate claim. Next trace the resulting groups to per-record
writes and the combined token credit.
