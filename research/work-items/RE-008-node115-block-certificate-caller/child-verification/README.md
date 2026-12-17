# RE-008 #3926 retained child QC verification

Consensus, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base b765d5572a15bd4e17e26e7e6be68b11696540ee. Independent MIT Rust.

## Reproduce

From root run
`bash research/work-items/RE-008-node115-block-certificate-caller/child-verification/check.sh`.
[Offline log](offline.log) records versions, current source hashes, VA
bytes, FDE extents, both locked builds and controls. Replays
[nested-writes](../nested-writes/README.md) and signed-front. Only
reconstructed Rust runs. Mutated sources live temporarily under work.

## Evidence and implementation

Previously the retained proof accepted an arbitrary nested callback.
NestedScratch::admission in src/node115-certificate-caller/src/nested.rs
connects replay_admission to decide_nested and the result writer.
In 0x4fae100..0x4fae2e6 the signed child QC argument is child+0x178
and the state comes from r13. On failure 0x4fae1ae copies 72 bytes.
0x595fd20 compares QC+32/+40 against state+80/+88 decimal, then
uses QC+48/+56/+64 and the hash at +72. The verifier at 0x595f880
uses +64 for stake selection. Its quorum slot 0x64e8780 resolves to
0x595bc40, which loads fraction bits at state+136. On a higher first
pair word, verifier failure is consumed before mismatch. Acceptance
branches to 0x595ff78 and the diagnostic call followed by ud2.
The adapter supplies both pairs to a nonreturning hook.

## Comparison and limitations

tests/admission.rs adds 12 cases each for a nonzero ring head and
a logical tree. Checks include behind, unequal, ordering, older mismatch,
stake miss, unknown key, exact two-thirds stake, failed recovery, exact
half participation, success through child digest, and both higher-pair
outcomes. The diagnostic uses a caught typed panic solely as a test probe.
Each profile passed 29 tests including these 24 traces, 2928 signed
comparisons and 2816 nested record cases. Reading fraction at +128
incorrectly reached recovery. Reading stake round at +56 put 8 instead
of 6 into the ordering failure. Both corruptions and both earlier scratch substitutions failed.

The resolver supplies a consistent logical signature map and state
snapshot. Native traversal, actual stack padding, real recovery, diagnostic
formatting and signed block rules are outside this comparison. No native
identity, masks, registration or gate. Next bind the signed block rules
at 0x59d6b80 to the same QC projection for primary certificate blocks.
