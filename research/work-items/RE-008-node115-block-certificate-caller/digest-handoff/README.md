# RE-008 #3926 · Serializer result to block digest

Consensus, Linux x86-64 #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base cea369cfc73fa307633b20a4fd1e6e47f49b209f. MIT. From repository root run
`bash research/work-items/RE-008-node115-block-certificate-caller/digest-handoff/check.sh`.
[Offline log](offline.log) contains tool versions, ELF VAs, FDE hashes and
raw disassembly, readelf relocations, independent vectors and Cargo results.
The check copies the installed Go distribution's vendored sha3 and cpu
packages into ignored work/ to run the oracle offline. No captured execution.
The parent verify.py requires unavailable pyelftools. This replay uses
the sibling trace reader and GNU readelf directly.

## Evidence

Previously block_digest accepted only a successful serialization. The
nested-certificate packet already observed the error fallback for votes.
Here the block writer at 0x5823fa6 joins the same status check at 0x582405a.
On success +0x18 of the result takes the live count from +16 of the
writer vector. Status at rsp+0x150 in 0x57e8d40 indexes nine signed
offsets at 0x935a70. Only slot 8 reads rsp+0x168. All other slots
zero r13d, with cleanup for 3, 5 and 7. On normal return they join
at 0x57e8e4b with zero second length. The first length remains 29.
0x5b3df10 sums and copies by +16 in each 24-byte descriptor. The
joined length reaches RDX at 0x57e8f11 before update via 0x64e0148.

## Implementation and limits

src/node115-certificate-caller/src/lib.rs now shares a post-cleanup
digest adapter with the success path. tests/handoff.rs checks all eight
error tags with stale bytes and rejects four out-of-table inputs as a
host guard. Nine Go LegacyKeccak256 digests match, including joined
lengths 135–137 and 271–273. Including 31 extra bytes changes each.
Both locked profiles passed 13 tests each including 18 stored block
fixtures. Dependencies unchanged. No claim that a valid block can
produce any error tag, or that allocation failures return normally.
No cleanup ABI, compiled comparison, masks, new registration or gate.
Next check the second digest call after a mismatch at 0x4fae260.
