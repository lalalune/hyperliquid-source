# RE-005 #3917 bridge withdrawal Agent word order

Linux x86-64 node #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
Base 8adba3593b7e8aab2e7aec175e3201c9f320f8cc.

## Reproduce

Run `bash research/work-items/RE-005-node115-bridge-request-abi-layout/withdrawal-agent-words/run.sh`
at repository root. The log records source and FDE hashes, tools, flags
via the script, and selected ELF VA instructions with bytes. Checkout
prefix and trailing whitespace stripped. Only independent Rust runs.

## Evidence

Change types: non-ui
Test results: 19 tests each debug and release. Both opt levels matched 1,769,831 bytes over 11,655 cases each.
Proof of change: src/node115-bridge-request-abi/src/tracker.rs now derives the previously external 33-byte struct reply from the type result, source and connection bytes, then the probe exercises withdrawal_conversion.
Runtime logs: [offline.log](offline.log)

0x46e1dea resolves to 0x14ceb60. Tag one from 0x14ceb93 copies
only the error at +8..+32. Otherwise 0x14cec0c constructs tag four
from reversed type bytes. 0x14cec9b consumes tag six with the copied
source (empty uses pointer one). 0x14cecf5 consumes tag one with the
32 bytes at +0x18. The jump table at 0x47b798 selects a digest for
the former and right-aligned direct copy for the latter. Both yield
tag four. Stores through RBX at 0x14cecfb..0x14ced54 establish the
three 40-byte slots. 0x14ced78 passes count three to 0x169e350.
For the serializer walk see RE-005-node115-bridge-request-token-path.
Replay extracts each producer permutation and the 0x169dfd4 append
permutation from loads, swaps and stores. Their compositions are
identity. Thus the digest pair at 0x14cee1e and 0x14cee4c consumes
96 bytes and returns 32 at +1 under tag zero.

## Comparison and limits

Flip every input bit in three tag baselines with five source lengths.
The source aliases a suffix of the fixture. The digest boundary returns
a supplied word then a selected slice. Check call counts, both arguments,
reply and conversion. Mutating any word or reply fails comparison.
Synthetic padding and tag two probe initialized snapshots only. No
allocator, native digest, cleanup, general ABI, compiled comparison,
normalization, registration or gate claim. Preserve the separate Agent
codegen mismatch in RE-010-node115-action-struct-hash. Next connect
the mode-dependent Agent producer and actual offline digest inputs.
