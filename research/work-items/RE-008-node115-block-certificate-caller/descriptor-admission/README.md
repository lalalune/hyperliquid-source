# RE-008 #3926 descriptor state and shared child results

Consensus, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 97f56afc8752742aebf5622c700c7c013adeae4a. Independent MIT Rust.

## Reproduce

From root run
`bash research/work-items/RE-008-node115-block-certificate-caller/descriptor-admission/check.sh`.
[Offline log](offline.log) records source hashes, versions, raw VA instructions,
locked debug and release results and failing mutated builds. The script
replays [signed-front](../signed-front/README.md) and creates temporary
Rust copies under work for the two negative controls. No captured execution.

## Evidence and change

Previously retained.rs accepted independent completed signed and nested
records and did not read descriptor+8. In FDE [0x4fadcc0,0x4fae0fb)
the word flows through r13 to rdx at 0x4faddcc, survives attachment
validation via rsp+48 and rbx, then enters 0x4fae100 in r8.
In [0x4fae100,0x4fae2e6) the child signed and nested calls use that
same word and the same destination at rsp+16. The five instructions
between the calls check the tag, branch and set arguments without
clearing the buffer. Either failure forwards all 72 bytes. The enclosing
signed call has a different destination at its own rsp+352.

RetainedRow::replay_admission connects both signed calls to the native
prefix projection and shares the variant-zero digest callback with proof
comparison. The nested input is the available 104-byte prefix. State is
opaque. The initializer load remains separate. Simulated scratch images
preserve written bytes without modeling actual stack addresses.

## Comparison and limits

tests/admission.rs crosses three parent layouts, three child layouts
and seven exits through AttachmentList::validate. All 63 traces check
records and owner counts including parent and child recovery failures,
provider error, nested partial write, parent mismatch, digest retry and
transfer. All 28 tests and 2,928 signed comparisons passed per profile.
Wrong state displacement and scratch reset both failed as expected.
Rule writes beyond the tag are synthetic probes. Native scratch contents,
recovery, stake provider, rule and nested internals remain unverified.
No compiled identity, masks, placement or full gate requested.
Next resolve the nested verifier's actual result write spans for each
rejection and preserve the untouched signed bytes through the adapter.
