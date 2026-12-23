# RE-008 #3928 · Which lookup paths feed the snapshot eligibility prefix?

Staking, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 21e3416e6a. Static comparison only. All addresses are ELF VAs.
The [logical projection](../RE-008-node115-staking-crate-map/eligibility-prefix/)
left the physical lookup paths and compiled identity open.

## Observations

The call at 0x3bcc5e7 in the [map constructor](../RE-008-node115-staking-identity-batch-25/)
targets [0x3d5d540, 0x3d5daa8), FDE 0x125d4cc, CIE 0x103d604,
LSDA 0x305f60. The first ring search returns to 0x3d5d70a. Its
`test rax,rax` and `jne` reject a miss directly. In contrast, the inner
and outer ring paths at 0x3d5d87a and 0x3d5d940 test AL, then check
RDX against the length before adding the head and wrapping the index.
The zero check at 0x3d5d7ba and unsigned comparison at 0x3d5d8bb
both address state+0x308. The latter rejects strictly smaller amounts.
The 32-byte input row advances independently of the output cursor.
The output budget decrements at 0x3d5d91e.

## Rust comparison

The Rust probe uses membership on the profile map, a protected set,
and two value lookups for the same owner. The names and unused fields
are inferred. The temporary rlib adds member.rs to the repository's
L1Map implementation. The emitted project function calls the collector
through a PLT32 relocation at +72. The verifier follows that symbol
and its four internal calls. This excludes alternate bodies left by LTO.

| Role | Target | Raw equal | Bytes after placement | memcmp fields |
| --- | --- | ---: | ---: | ---: |
| profile ring | 0x4554cb0 | 435 | 455/455 | 5 |
| outer tree | 0x35bdfb0 | 239 | 243/243 | 1 |
| inner ring | 0x45523a0 | 489 | 509/509 | 5 |
| outer ring | 0x4551930 | 435 | 455/455 | 5 |

All 16 GOTPCREL fields have addend -4. The tree loads the pointer into
R13. The ring helpers call through the slot directly. The dynamic symbol
at 0x64dfb50 is memcmp. S+A-P reproduces all four bodies without masks.
Their CFI agrees after allowing four extra trailing DW_CFA_nop bytes in
the last emitted FDE. These are existing dependency windows. No additional
registration or staking byte credit.

**Collector unmatched.** The emitted body has 1,379 bytes against 1,384.
Both have 54 ordered jumps, calls and returns in total. Each jump has
the same condition and reaches the same next control-transfer ordinal.
This comparison discards straight-line instructions, register choices
and exact landing points. In particular, zero limit and empty input
branch to distinct offsets in #115 and the same offset in the probe.
Four of nine call fields line up. Stack slots and output copying differ.
No collector bytes are masked, padded or counted. The profile branch
and both threshold instructions are checked separately. Using get for
membership instead yields 886 bytes and 33 transfers in this build.
This control distinguishes compilations and does not establish unique
source syntax. Full raw bodies and relocation records are in comparison.json.

## Collector unwind comparison

The CIE agrees after resolving the target personality reference through
0x64efa28 to 0x5cad7b0. The object has PC32 references for the personality,
body and LSDA. Both instruction streams save six registers and allocate
0xe8 bytes. After the initial 17 bytes, DW_CFA_advance_loc2 spans 1,315
bytes in the target and 1,310 in the probe through the stack restoration.
The other CFI opcodes agree with four additional trailing DW_CFA_nop
bytes in the probe. The raw FDEs and LSDAs differ.

[unwind.py](unwind.py) decodes the cleanup-only call-site tables.
Offsets below are relative to each collector. The first range begins
at the key argument setup before the profile ring call and ends at the
return address of the outer ring call. It contains calls 2 through 6
in address order. The second range has no landing pad.

| Body | Cleanup range | Pad | Remaining range |
| --- | --- | --- | --- |
| #115 | [448, 1024) | 1343 | [1024, 1384) |
| probe | [448, 1013) | 1338 | [1013, 1379) |

Immediately after the sole return, both pads save RAX, skip deallocation
on zero capacity, otherwise pass the buffer, capacity shifted left by five
and zero flags to the slot at 0x64df4a0, then resume via 0x63f0a50.
The target uses stack offsets 8 and 16 for capacity and buffer. The probe
uses 16 and 24. The comparison checks the cleanup instructions and the
call destinations separately. It does not establish all-path data flow
into those stack slots. Mutating the CFA advance, first range length,
landing offset or action index in either record fails the comparison.

## Reproduce

Run from the repository root on Linux x86-64 with Python 3.12.3,
Capstone 5.0.7, pyelftools 0.33 and rustc 1.95.0. Both builds of
the probe use edition 2024, checked overflow, PIC and opt-level 3.
The collector uses three codegen units and ThinLTO with import limit
100 and inline threshold 225. The linker is disabled for object capture.
Only the separate local Rust test harness executes.

```sh
p=research/work-items/RE-008-staking-eligibility-3d5d540
python3 -Bu "$p/verify.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x3d5d540 --stop-address=0x3d5daa8 artifacts/node/115/hl-node
```

## Evidence

- Change types: non-ui
- Test results: [offline.log](offline.log) records repeat builds, branch inversions, shifted placements and every single-byte helper flip.
- Proof of change: [comparison.json](comparison.json) retains target and candidate bytes, symbols, field positions, helper unwind records, transfer lists and the negative build. Regenerate with the same command plus `--write`.
- Runtime logs: [offline.log](offline.log) includes 229,376 logical cases covering all eight ring/tree combinations, missing profiles and diagonal values, protected owners, repeated keys, zero and maximal limits, zero and maximal weights and prior flag states. Another 18 empty or zero-budget cases check buffer and flag preservation. These check the authored model against the observed selection rules. No captured code ran.

Collector byte identity, full caller identity, transitive helpers,
allocator, unwinder, data and vtables remain open. No gate change.
Next isolate why the zero-limit path rejoins before restoring the output
cursor and why the emitted success path reuses the input key copy.
