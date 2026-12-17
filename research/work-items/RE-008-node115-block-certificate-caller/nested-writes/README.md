# RE-008 #3926 nested certificate result writes

Consensus, Linux x86-64 #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base b0ad8113db752e2a5cfc7c3f9f9ec618a0308e1f. Independent MIT Rust.

## Reproduce

From repository root run
`bash research/work-items/RE-008-node115-block-certificate-caller/nested-writes/check.sh`.
The [offline log](offline.log) includes tool versions, source hashes, relative
relocation, raw ELF VA instructions, FDE hashes and checked builds. Uses
the signed-front locked builds and its existing fixture comparison.
No captured execution.

## Evidence and implementation

Previously the typed decision exposed a tag but no output byte provenance.
In src/node115-certificate-caller/src/nested.rs the caller now projects
Output<Verdict> into an initialized result. FDE 0x595fd20..0x596000d
writes only a tag for behind, unequal and empty success. Ordering failure
adds three words at +8. Mismatch constructs a separate record at rsp+120,
including four words at +8, then copies all 72 bytes at 0x595fef2.
The verifier call at 0x595fda3 uses rsp+8 instead and cannot supply these
padding bytes. Its accepted diagnostic branch has no normal output.

The other call at 0x595fe9b passes the destination directly. In verifier
0x595f880..0x595fd17 quorum, signature and success write only the tag.
Provider 0x595e5c0..0x595e80a via slot 0x64e64b0 writes round at +8
on miss. Collector 0x4e00160..0x4e00690 overwrites even the previous
provider pointer with signer bytes +1..+20 on unknown key. Both errors
copy the entire verifier scratch, including overlapping stores.

## Comparison and limitations

stores.py propagates bytes through selected decoded MOV slices with
explicit register inputs, including the collector's unaligned intermediate
loads. Branch selection follows the existing nested decision relations.
256 distinct patterns across 10 returning paths and a no-commit control
gave 2816/2816 comparisons in each profile. Substituting caller bytes
for mismatch or lookup failed cases 7 and 8 respectively. The no-return
case tests the adapter contract only. Actual stack contents, drops, unwind,
native ABI and whole-body identity remain open. No masks, registration
or gate. Next connect child prefix and typed verification to this writer.
