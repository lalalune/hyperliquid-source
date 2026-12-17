# RE-010 #3920 selected clearinghouse tables

Component dex-registry, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 78d734c313aea5277c416767d6f15873aa88d461.

## Evidence

Change types: non-ui

Runtime logs: [offline.log](offline.log) records compiler versions, hashes,
ELF VA bytes, FDE bounds and offline results. From root run
`bash research/work-items/RE-010-node115-dex-disable-precedence/selected-tables/replay.sh`
on this revision. Only source builds execute.

Proof of change: The previous AssetRequest step required an external
membership predicate. The indexed_step in src/dex-registry/src/registry/admission.rs
uses the same selected metadata for membership and insertion. At
0x38b3fde Main is R13, passed as R8 at 0x38b405c. Existing RBX uses
index times 0x510 at 0x38b4032. Staged RBX uses pair plus 0x200 at
0x38b4047. Both go to 0x447d760 as RSI. On 0x1a2 the same two address
calculations recur at 0x38b40ac and 0x38b41b2 for RBP passed as RSI
to 0x446bf60. This assumes stable vector contents across the checks.
0x446bf88 forwards RSI into the [membership path](../table-membership/README.md).
Only successful metadata results reach 0x38b4230.

Test results: Base E0599. Patched 24 tests and two doctests per
profile, including eight registrations across flat/tree, staged/live
and Main-only/selected-only keys. The Main suffix positions run in
reverse order. A missing selected key stops before parsing or publishing
any row. Substituting Main's key for the staged key fails the parser
guard. These are branch-derived checks on synthetic rows. No compiler
identity comparison, masks, gate or window request. Prefix display,
decimal conversion callbacks and constructor layout remain external.
Next recover owned admission diagnostics.
