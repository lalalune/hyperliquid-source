# RE-010 #3920 · Existing-row RegisterAsset admission

Component dex-registry, Linux x86-64 node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 4334796063ed29af1f600fd2fc0e18d112023408.

## Evidence

Change types: non-ui

Runtime logs: [Static offline trace and tests](offline.log). Run at
the patched revision from repository root with
`bash research/work-items/RE-010-node115-dex-disable-precedence/existing-asset-admission/replay.sh`.
Rust/Cargo 1.95.0 locked offline debug, Python 3.12.3, Capstone 5.0.7,
binutils 2.42. No captured execution. Use each earlier packet's own
revision to replay its tests as the error enum and fixture evolve.

Proof of change: Inside ELF VA FDE 0x2c47660..0x2c4d2e9 both raw 0
and 1 from R12D select 0x2c4775d via signed offsets at 0x60a7a8.
Unsigned length at +0x88 >=101 leads to 0x158. Below that bound,
0x2c47abd calls through 0x64e6a68 (relative relocation 0x446af70)
with +0x80 pointer. This packet concerns only lookup word 0x1a2 and
payload +8 equal to i64::MIN. A successful lookup with another payload
word instead branches at 0x2c47af6, reaching 0x156 on the zero-global
path. Failed lookup with another word branches to 0x2c47fb3.

For the included route RBX receives the row and 0x2c47b01 sets AL=1.
Both 0x60a800 entries select 0x2c47a67, setting CL=8
([RegisterAsset](../../dex-registry-sub-deployers-115/name-table.tsv)).
At 0x2c48356 non-Main rows reject any nonzero +0x468 with 0x178
before checking owner or delegate. Together with [selector order](../selector-order/README.md),
[batch flags](../batch-flag/README.md) and [migration](../migration-admission/README.md),
this removes the last permission-first case in src/dex-registry/src/registry.rs.

Test results: Base fails RegisterAsset for a stranger on ValidatorDisabled
with UnauthorizedDeployer. Patched tests/integration.rs checks 22 ordinary
selectors x (2 enabled callers + 3 disabled states x 3 callers), two
additional enabled delegate checks and separate migration assertions.
7/7 tests pass. Detected 4/4 altered table displacements and 2/2 altered
flag/selector immediates. No compiled comparison, masks, registration
or gate request. New-row creation, general payload validation and
downstream mutation remain outside this authorization projection.
Next trace 0x2c47fb3 and determine which missing-row results permit creation.
