# RE-010 #3920 · Which row resolves after HIP-3 metadata changes?

Component dex-registry, Linux x86-64 node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 7b1575460db65981f2b7b7b0c2d31c869e8ca31c.

## Evidence

Change types: non-ui

Test results: From the patched root run
`bash research/work-items/RE-010-node115-dex-disable-precedence/live-row-lookup/replay.sh`.
GNU binutils 2.42, Rust/Cargo 1.95.0, locked offline debug tests with the existing
src/dex-registry manifest. Base plus new fixture fails on stale Pdi(1).
Patched registry passes all seven tests including two doctests.

Runtime logs: [Offline output](offline.log) contains digest, FDEs, caller
xrefs within 0x2c47660..0x2c4d2e9, relocations, full helper disassembly
and both test runs. Only independently built Rust ran.

Proof of change: At ELF VAs 0x2c47a0d and 0x2c4aff1 the two GOT calls
resolve to 0x446af70..0x446b06e and 0x446b070..0x446b16e respectively.
Both loops advance by 0x510. At 0x446afc0 and +0x100 in the twin,
subtracting row[0x378] from zero overflows only for i64::MIN, skipping Main.
The schema at +0x4a0 supplies length and pointer. The relocation at
0x64df9f8 identifies **bcmp**. Zero immediately selects that row (0x1a2),
exhaustion yields 0x156. Empty input selects row zero for nonempty storage.

## Implementation and limits

src/dex-registry/src/registry.rs now scans current metadata in physical
order and projects the pointer to Pdi. Registration uses the same scan
for its existing duplicate rule. This trades indexed lookup for linear work.
The integration fixture changes a name through get_mut, checks prefix,
case and embedded zero, reuses the freed name, then corrupts uniqueness
and replaces the first match with Main. These are synthetic API controls.
No claim that the node allows renaming or duplicate registration. Rust
retains None for empty storage with empty input where the ELF takes a
diverging branch. No native execution, ABI, cleanup, compiled comparison,
normalization, window registration or gate claim. Next trace which other
selectors check the disabled byte before the owner.
