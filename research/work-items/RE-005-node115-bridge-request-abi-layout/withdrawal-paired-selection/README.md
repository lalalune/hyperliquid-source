# RE-005 #3917 bridge paired withdrawal selection

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
at base e3b40e9140082a3892ea1ce698c248bc45b62a91.

## Reproduce

Run `bash research/work-items/RE-005-node115-bridge-request-abi-layout/withdrawal-paired-selection/run.sh`
from the repository root. The log combines both streams with checkout
prefixes and trailing spaces removed. Tool versions and current source
hashes are included. Only synthetic Rust runs. [Regression excerpts](regression.log)
record separate prior packet replays on this revision.

## Evidence

Change types: non-ui
Test results: 19 tests each in debug and release. Optimizations 0 and 3 each matched 699108 bytes over 3856 differential cases. Five branch inversions rejected.
Proof of change: src/node115-bridge-request-abi/src/handoff.rs now connects prepare_withdrawal to update_store through apply_paired. src/lib.rs exports SelectionUpdate. tests/handoff.rs exercises selection on promotion, late replacement and invalid tag.
Runtime logs: [offline.log](offline.log)

Previously the store accepted any prepared tag-one request without
modeling which paired-hit branches reach it. ELF VA 0x44d7765 calls
0x368acd0 then writes only the two-byte wrapper tag at 0x44d776e.
The tracker stages R8+1 into two lanes, including a search copy at
frame+0x2a0. On the history ring path 0x368b027 skips on miss. On
the tree path the comparison at 0x368b106 takes 32 bytes. Assuming
a stable history hit and outer lookup, zero at the selection byte
requires equality of the saved RCX word and 16+4 address bytes at
0x368b1d6..0x368b21f. Neither mismatch reaches the store.

For an existing pair the entry helper returns the store in RAX at
0x368b41c. A zero selection discriminant takes 0x368b537 without
threshold calls. Otherwise 0x368b435 runs before 0x368b478. Only a
zero low byte permits the second call at 0x368b490. Nonzero then
writes zero and two lanes of the nested key at 0x368b49d..0x368b4c5.
Both updates receive frame+0x200 and the original R9 pointer. Neither
reads the prior value. The logical key omits four padding bytes.

## Comparison and limits

The static oracle varies all 256 signer bits and 224 nested key bits
individually, insertion versus replacement and both predicate results.
It checks callback observations, selection, rows and wrapper output.
The four internal outcomes are model labels. Only 0x1a2 is the normal
wrapper tag. A malformed tag is rejected by the Rust projection.
History entry resolution, threshold computation, pair creation,
clone and cleanup, signing and runtime equivalence remain outside this
comparison. No compiled tracker comparison, masks, registration or
gate requested. Next trace the read-only 0x3686d90 inputs and early
returns for an empty or unmatched history snapshot.
