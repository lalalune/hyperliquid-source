# RE-010 #3920 DEX registration from admission to both stores

Component dex-registry. Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference b316acff97f5b40ba85fbf3a1f18d96b899006fe.

## Evidence

Change types: non-ui

Runtime logs: [offline.log](offline.log). Run from repository root
`bash research/work-items/RE-010-node115-dex-disable-precedence/asset-handoff/replay.sh`
with the cached dependencies of [asset-text](../asset-text/README.md).
Includes compiler versions, digests, FDEs and focused ELF VA bytes.
Only independent code and licensed helper sources run.

Proof of change: Reference E0432. AssetRequest::step in
src/dex-registry/src/registry/admission.rs now binds the same record
to both callbacks. Previously the caller supplied two unrelated closures.
At 0x38b4056 the original R15 goes to [admission](../asset-admission/README.md).
The indexed path spills the returned words to +0x98 and +0x90 and restores
them at 0x38b40fd. Both paths copy 56 bytes from R15 at 0x38b41bc,
passing the copy via RCX at 0x38b4206. The flag checked at +0x34 is
saved at rsp+0xf in 0x3c421c4 and becomes record byte +0x1c.
Precision comes from +0x35. The [oracle](../oracle-append/README.md)
takes the metadata ID and value. The override call at 0x446c1b5
receives that ID and the Main ID. The perp push at 0x38b4230 receives
the metadata pair, independent of Main ID.

Test results: 18 tests and two doctests per profile. The new
registration_pair.rs sequence rejects a staged miss, then checks
two commits interleaved with conflicting flag, duplicate, parse and
zero errors. It verifies helper access counts, five store lengths and
reversed Main IDs including zero. This test supplies controlled parsers.

The independent packet harness binds the earlier real decimal helpers.
For 250 mode-2 fixtures with digits 0..6, text is constructed from
the coefficient limbs, sign and scale. Expected amounts come from the
retained scaler TSV. Each trial uses a fresh PDI 1 and synthetic Main
rows varying the matching position from 0 to 6. All 158 successful
amounts reached three lanes and the perp tail. All 92 rollbacks left
only Main. Two further scientific inputs give half-even amounts 42 and
44. The 252 result lines match across debug and release, SHA-256
5914e82013029052454e6c1a50ab86c231b7959c757ef0979f7c8228b5435e93.
Separate reruns of sibling asset-admission and asset-text replay.sh
passed, preserving the text output hash
1a3279e20a8b3478a3373b225e7f3b61247cdf5cb83729d3a3299abfa011a353.

The production adapter accepts prefix, rules, key membership, stamp
and both decimal bindings. The ignored pointer token is zero. No raw
allocator, unwind, compiled identity, normalization, byte registration
or gate claim. Next resolve the key membership helper for keys >=50.
