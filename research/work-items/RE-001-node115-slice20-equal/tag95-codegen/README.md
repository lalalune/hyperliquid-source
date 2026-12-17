# RE-010 #3914 — Can a nested Rust enum reproduce the tag 95 destructor?

l1-shared, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 522292cf5657ddddc2c09f0ba069a235d726b13b had the caller
projection through the final release but no full compiler comparison
at [0x53dc0b0,0x53dc16b). This experiment tests the six-way selector
with a nested VecDeque of 32-byte pairs and BTreeMap of 20-byte keys
and eight-byte values. The source types and variant names are hypotheses.

## Evidence

Change types: non-ui

Proof of change: At repo root run
`bash research/work-items/RE-001-node115-slice20-equal/tag95-codegen/build.sh`.
Runtime logs: [offline.log](offline.log) records hashes, tool versions,
symbol-relative disassemblies, original compiler hex and JSON per build.
File offset is VA minus 4096. No executable run. Only the local MIT
probe uses the allocator profile from RE-002-node115-collections-monomorph-census
(see its licenses.json for sysroot and allocator terms). Locked offline
Cargo dependencies must be cached. The allocator matters here because
plain optimized object probes passed alignment 8 to __rust_dealloc.
The ThinLTO probe emits flags zero and a GOT reference to _rjem_sdallocx.
No production dependency change.

## Implementation and comparison

The prior tag95-tracker packet establishes the incoming tail jump at
0x53dbf24. Probe src/lib.rs takes the address of compiler drop glue
and retains separate iterator users. Earlier exploratory builds that
dropped a box or failed to keep a distinct iterator next user produced
916 and 140 bytes respectively, with additional box cleanup or different
inlining. The two retained builds use the same nested payload and vary
only inner variant order. A direct comparison covers all 187 bytes at
section offset zero. No masks, padding changes or substitutions. Apply
only the two compiler relocations as destination minus field VA minus
four. Both use the target-observed slot 0x64df4a0 (relative relocation
to 0x635de30) and direct 0x51dcbd0 (existing rust-alloc catalogue entry
node115-w20-sysroot-mono-51dcbd0). These placements depend on the target.
They do not prove allocator identity or independently predict addresses.

Test results: Two optimized objects per variant compare identical.
Queue first gives 71/187 raw and 76/187 placed. The suffix at +0x79
through return matches after placement, including the +0xa7 call field.
Tree first gives 35/187 raw and 39/187 placed. Both produce the same
loop from +0xa0. The indirect release field moves from target +0x75
to +0x30 or +0x78. Neither full body matches. No registration or gate.

Each variant agrees for 18 selected first-word/root combinations on
ordered non-dispatch instructions and destinations through first call,
tail jump or return. The projection abstracts flags and scratch values
used solely for branch selection. NEG sets overflow only for 2^63 and
carry for nonzero. The target instead compares with 2^63+1 and 2^63
before testing zero on the queue edge. Four mutations per variant test
the two relocation fields, dispatch threshold and back edge. See the
sibling tag95-cleanup packet for downstream effects. Next isolate why
rustc hoists the zero test or fuses it with the sentinel comparison.
