# RE-001 #3906 · MessagePack L1Map cleanup at four row sizes

Foundation. Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 1885f30f46, including the repository MIT RE-008-alt-exchange-book-rmp
models. The earlier RE-001-node115-foundation-rmp-epoch-rows comparison
left seven non-relocation bytes open at 0x37647b0. Can the two distinct
destructors in that visitor be recovered from Rust across four layouts?

## Evidence

ELF virtual addresses, half-open .eh_frame ranges. Each caller site is a
direct call at +0x135 in its enclosing FDE. The size-hint clamp is the
integer quotient of 1 MiB by the row size. A zero hint skips allocation.
The indexed branches, the immediate in each growth helper and the
duplicate-key bytes at 0x79dce8 are checked against the ELF in replay.py.

| Visitor | Caller site | Inferred key and value | Stride | Clamp | Raw | Equal outside relocations |
|---|---|---|---:|---:|---:|---:|
| 0x373f550..0x373faaa | 0x3341415 | OutcomeDeployer, DeployerState | 104 | 10082 | 1293/1370 | 1290/1290 |
| 0x3763390..0x376377e | 0x3126455 | Round, CValidatorStakes | 80 | 13107 | 929/1006 | 926/926 |
| 0x37647b0..0x3764bfe | 0x31e68f5 | UserUsd, ValueState | 96 | 10922 | 1029/1102 | 1026/1026 |
| 0x3764c00..0x37650f1 | 0x322d985 | L1TxHash, Proposal | 160 | 6553 | 1184/1265 | 1181/1181 |

The key strings at 0x7c86b3, 0x7d3b21 and 0x459370 support the newtype
interpretations. 0x32b1830 references at, ndo, vnm, a and sd. 0x33a7340
references validator_to_stake, hv and max_n_validators. 0x30c6800 references
title, votes and quorum. In the remaining case 0x329c120 references user
and usd, and 0x333a320 references vks and hvs. Its nested calls reach
the BridgeValidator and CValidator visitors through 0x33194c0 and
0x318d340. The strings by usd and hvs say UserAndUsd and LatestValue.
UserUsd and ValueState are model names. Exact field types, aliases and
default behavior remain inferences.

Each decoded pair enters a vector before the unique-key conversion.
On error the loop passes a whole row to the same function during normal
and exceptional cleanup. If growth unwinds before insertion, a separate
call drops the value. The first observed loads in the paired functions
differ by the value offset. The offsets below are relative to RDI.

| Visitor | Row helper | Value helper | Loads | Vector helper |
|---|---|---|---|---|
| 0x373f550 | 0x3d86960 | 0x36e0260 | +24 / +0 | 0x36d3f50 |
| 0x3763390 | 0x3d833b0 | 0x36df980 | +24 / +16 | 0x36d0c20 |
| 0x37647b0 | 0x3d89580 | 0x36d2630 | +32 / +0 | 0x36d6720 |
| 0x3764c00 | 0x3d95770 | 0x36dc730 | +32 / +0 | 0x36cee50 |

## Implementation and comparison

src/main.rs defines the generic visit_map in the binary crate alongside
explicit references to the four value destructors. src/lib.rs instantiates
append and collection in the library. This division with 16 codegen units
reproduces both calls at 0x37647b0+0x36d and +0x3fc without the earlier
extra pointer adjustment at +0x358. It also reproduces the distinct value
call at +0x3dc. The build is a static comparison harness. The original
partition, compiler flags and dependency graph remain unknown.

Four distinct post-ThinLTO STT_FUNC bodies, 4743 bytes, 4435 raw equal,
4423/4423 equal outside 80 four-byte PC32, PLT32 and GOTPCREL fields with
addend -4. No fully raw-equal function. bodies.bin contains compiler output
in census order. census.json records both hashes, raw differences, every
field, symbol, slot and resolved destination. The import at 0x64df508 is
memcpy. 0x63f0a50 is the _Unwind_Resume PLT entry. CFI comparison excludes
the CIE personality pointer, FDE CIE reference, initial location and LSDA
pointer, checking the references separately. The personality slot
0x64efa28 resolves to 0x5cad7b0. Exception tables match byte for byte.

One-bit changes to every field pass masking but fail destination checks.
Substituting each valid value function for the row call also fails.
A one-byte shift and a non-field bit flip fail byte comparison. In the
control build only the four value-drop references are removed. Deployer
and Proposal become 16 bytes longer. Round and UserUsd keep their lengths
but only 408 and 192 bytes respectively match raw, both failing after
masking. offline.log retains the controls, xrefs and both positive runs.

## Reproduce

Run from the repository root on Linux x86-64 with rustc 1.95.0
(59807616e, LLVM 22.1.2), Python 3.12.3, pyelftools 0.33, Capstone 5.0.7
and GNU c++filt 2.42. Use fresh directories. build.sh sets v0 symbols,
release ThinLTO, overflow checks, 16 codegen units and five jobs. Cargo
uses the locked, vendored dependencies offline. No captured binary or
comparison executable runs.

```sh
p=research/work-items/RE-001-node115-foundation-rmp-row-cleanup
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/build.sh" work/proof17-1
bash "$p/build.sh" work/proof17-2
bash "$p/control.sh" work/control17
python3 -B "$p/replay.py" work/proof17-1 work/proof17-2 --control work/control17/target >work/check17.log
cmp "$p/offline.log" work/check17.log
python3 -B research/work-items/RE-008-alt-state-decoders/census.py --packet "$p" --verify
```

## Remaining gaps

No helper or twin credit. The direct helper comparisons are diagnostic
and limited to definitions found in the row_reads objects. For example,
0x33a7340 matches 8022/8422 raw and qualifies after masking. The two
UserUsd and Proposal destructor pairs qualify too. The other two pairs
differ in length. The DeployerState reader is 8887/8889 bytes and the
Proposal reader 12778/12766. Even the equal-length 0x3cb6f00 and
0x3cba660 collectors differ outside relocations. External allocator,
panic, deeper call chains, indirect data and vtables, whole-ELF placement
and runtime behavior remain open. No gate requested. Next compare the
nested collection destruction at 0x3d833b0 and 0x36df980 to determine
why both compiled bodies are 101 bytes shorter.
