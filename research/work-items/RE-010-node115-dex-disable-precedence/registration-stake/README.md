# RE-010 #3920 RegisterAsset stake calls and rejection forwarding

dex-registry, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
on base a3e7614aa8f01d77edf424d5b6fd5420439e017b.

## Evidence

Change types: non-ui

Runtime logs: [offline.log](offline.log), from repository root via
`bash research/work-items/RE-010-node115-dex-disable-precedence/registration-stake/replay.sh`.
Static only. Locked offline Cargo and Rust 1.95.0, Python 3.12.3,
Capstone 5.0.7, binutils 2.42.

Proof of change: Inside ELF VA FDE 0x2c46270..0x2c472b3 the saved RCX
at rsp+0x28 is the [deployer](../registration-principals/README.md).
The sentinel branch at 0x2c464b1 and successful creation check at
0x2c46975 lead to identical zero tests. PCMPEQB on 16 and 4 bytes
against zero followed by PAND and PMOVMSKB skips the call only when
all 20 bytes vanish. Otherwise RDX points to a copy of those bytes.
Both direct calls reach 0x2c59480. ECX is 4 at 0x2c4651c (existing)
and 0 at 0x2c469dd (new). The interpretation as no additional unit
versus one HIP-3 unit follows src/exchange/src/stake_requirement.rs.
The target entry separates selector 4 at 0x2c594a1.

Each caller compares the low word with 0x1a2. For any other tag, replay
tracks the vector loads and stores from rsp+0x30 to R12, including
overlap at output offsets 96..97, plus AX to offset zero. Both maps
are identity on 112 bytes. The Rust callback takes initialized synthetic
bytes. No claim about initialized padding or ownership of native pointers.

Test results: Base lacks check_registration_stake. Patched registry.rs
and tests/integration.rs pass seven tests each in debug and release.
compare.rs matches the disassembly-derived call and copy rules on
2,752,512/2,752,512 inputs (two routes, zero and each single high bit
byte position, every u16 tag). Substituting caller, forcing selector
zero, ignoring the final four bytes or narrowing the tag changes
1,310,720, 1,310,720, 524,288 and 10,200 observations respectively.
No captured execution, compiled comparison, masks or gate request.
The exchange calculation, prerequisites and cleanup remain external.
Next resolve the post-stake lookup at 0x2c4654d.
