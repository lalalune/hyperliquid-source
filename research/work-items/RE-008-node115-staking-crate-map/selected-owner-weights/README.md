# RE-008 #3928 staking · selected owner weights

Linux x86-64 #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Working base 1f37c3a6894c1593944ac40ff9a5e78a8524e733. Before this change
the vote caller required precomputed signer weights. Independent Rust
SelectedOwners::voting_weights in src/node115-staking/src/snapshot.rs
now reconstructs the intermediate owner map after eligibility and truncation.

## Evidence

Run from the root with
`bash research/work-items/RE-008-node115-staking-crate-map/selected-owner-weights/replay.sh`.
offline.log preserves source/lock/target hashes, tools, FDEs, selected linked
VA instructions and test output. Only new Rust ran. No captured code ran.

* 0x3d5d613 loads row +24. 0x3d5d8d0 sets the shared flag only for
  nonzero accepted rows before storing and decrementing the limit.
  0x4224d84 skips fallback on this flag. Otherwise 0x4224e60 increments
  a zero value when the protected set is empty or the 20-byte key matches.
* Carry on the total exits to 0x4225417 via 0x4225159. Zero total probes
  for an entry at 0x42257b5. A nonempty map exits, an empty one can still
  acquire protected owners. 0x422529c multiplies by 1000 before division.
  Overflow exits without undoing earlier stores at 0x42252da.
* 0x4225380 adds matching weights and retains their maximum. 0x42253c6
  computes twice the scaled sum minus three times the protected sum
  excluding one maximum. Borrow or fewer than four protected keys skips
  adjustment. Otherwise 0x42254c4..0x42254fb rounds (difference + 1)
  up over (protected count - 3). 0x4225713 obtains each entry, inserting
  zero on vacancy (0x3f18c34), then adds that quotient. For a realizable
  map the scaled sum is at most 1000 and the per-key increment at most 2001.

## Comparison and limits

77 locked offline tests passed. The optimized Rust driver matched 27392
vectors against check.py using pinned target constants, unbounded products,
sorted subset sums and strict integer division. All 17 changed encodings
failed static checks. Includes missing keys, all zero, total overflow and
partial scaling. These are static semantic checks with synthetic inputs.
No byte comparison, masks, ABI, link closure or gate claim. Assumes unique
owner keys in native sorted order and the chain-selected protected set.
Selection, sort priority and self-delegation eligibility upstream remain open.
Next trace the final 0x3bcb9a0 signer projection into the jail tracker.
