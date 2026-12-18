# RE-008 #3928 · Which rows does reward staging collect?

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 6fbce5931b. Static comparison. Only the authored test harness runs.
Scope is the missing collector between the reward map and iterator, with
direct comparison of both adjacent functions in the same build.

## Observations

All addresses are ELF VAs with exclusive ends. In .text subtract 0x1000
for file offsets. The reward driver [0x422c320,0x422c95f) calls 0x3bcb810
at 0x422c7fc. Its call at 0x3bcb874 reaches [0x3dce3c0,0x3dce6a1),
FDE 0x126dfc0, LSDA 0x30dea8. Both calls at 0x3dce3df and 0x3dce5b4
reach the same step 0x3d66500. The next instructions compare a dword
at result offset 24 with 2. That tag stops collection. No filter removes
the other tags. The first exhausted step stores capacity zero, pointer
eight and length zero. The nonempty branch uses either two remaining
ring spans divided by 40 or the tree count at iterator +64. The initial
capacity is at least four and otherwise the saturating lower bound plus
one. At 0x3dce46d the allocation limit is floor(isize::MAX / 40).
Growth calls 0x43bd910 at 0x3dce571. The unwind tail frees the partial
allocation and resumes. The full 737 bytes include that cleanup.

The step loads the minimum stake, not the second stake word, as observed
in RE-008-node115-staking-crate-map/epoch-reward-selection. The comparison
now checks all seven floating-point references and both source records
against the compiled data. At 0x6487478 and 0x6487460 the paths resolve
to l1/src/qtys/impl_wei.rs and l1/src/qtys/mod.rs, lines 6 and 835. Both
24-byte records end in the word 1. The layout calls it column, an inference.
The serialized file pointers are zero in the records. Their RELA targets
and path contents are checked separately.

## Implementation and comparison

The MIT bridge.rs and probe.rs adapt identity batches 13 and 25 and
the lifecycle tree probe's extra reserve users. This build replaces the
opaque iterator and dummy lookup with real ring/tree iteration, size
hints, binary searches, staging and map collection. It keeps a distinct
generic sorting method in the upstream crate to share driftsort_main.
No claim about original crate boundaries. The stage output type is
`(Address, Option<Wei>)` with a 20-byte key. Batch 25's Key32/u64
stand-in also occupies 40 bytes. The joint build reproduces the caller,
step and deduplication with an owner key, and retains ineligible owners
with a missing reward. A depleted reserve changes the amount staged,
while the map receives the full computed reward.

Of 16 distinct full FDE comparisons, one is raw-identical (0x3d99e80),
ten match after placement and five have unequal extents. The eleven
matches cover 7,418 bytes. **Only 0x3dce3c0 is new**, tagged rust-alloc
in staking as it is the sysroot Vec specialization. Its 706 raw equal
bytes become 737 after eight actual compiler fields. The two step calls
and reserve and resume edges are PLT32. The two handle_error references,
malloc and sdallocx are GOTPCREL. Placement uses S+A-P with addend -4
and no other masking. The collector is unique among equal-length FDEs
outside those fields. Two insertion-sort symbols place at 0x4370660
and count once. The verifier checks the CIE and CFI program separately
from addresses, allowing only four trailing zero CFI bytes where reported.
The collector has that padding difference and equal 24-byte LSDA sections.
See census.json for raw object and placed bytes, RELA records, target
frames, numeric constants, panic data, report paths and unmatched outputs.

## Controls, gaps and replay

A zero lower bound reduces the collector to 621 bytes without changing
the step. Selecting the second stake field keeps all collector bytes but
changes the 1,373-byte step. Each matching body must reject every single
byte mutation, each shifted binding and both short and long inputs.
The 728 system-allocator cases cover both map layouts, empty and wrapped
inputs, thresholds 20 and 64, missing profiles, inactive and jailed
signers, zero and missing reserves, exhaustion, invalid rates, 1.01,
rounding and the underflow event count. They exercise the authored
model with a counting sink, without executing captured code.

Remaining mismatches (source/target) are ring shrink 0x4568770 371/362,
tree step 0x37c2ef0 520/552, staged entry 0x3ccdf00 449/1103, or_default
0x3f16c10 319/255 and finish_grow 0x43bd550 349/233. The entry model
omits representation transitions. Reporting, driftsort implementations,
allocator, transitive helpers, vtables, integrated layout and component
identity stay open. No gate change. Next replace the staged entry model
with the full promotion and demotion logic and recheck the same call edges.

Run from repository root with Python 3.12.3, pyelftools 0.33 and rustc
1.95.0 (59807616e). The verifier builds the rlib and ThinLTO cdylib twice
with 16 downstream units, LLVM import limit 100, opt-level 3 and overflow
checks. Only saved objects are used with the linker disabled. The system
test binary is built separately. Exact arguments are in census.json and
census.py. No Cargo graph is assumed. Use --write to regenerate the
binary and JSON.

```sh
p=research/work-items/RE-008-staking-reward-rows-3dce3c0
python3 -B "$p/census.py" >work/reward-rows.log
cmp "$p/offline.log" work/reward-rows.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x3dce3c0 --stop-address=0x3dce6a1 artifacts/node/115/hl-node
make verify catalogue-check
```
