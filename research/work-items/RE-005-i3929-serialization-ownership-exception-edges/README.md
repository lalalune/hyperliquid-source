# RE-005 #3929: attachment-vector exceptional release ownership

- Component: serialization / ClientBlocks attachment decoding.
- Target: Linux x86-64 hl-node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source/reference base: `d4ecce810ca2c86ff342b1a3f5e2f68c4d33a254`.
- Status: static observations and ABI-conditioned control-flow proof.
  No Rust implementation, byte-identity credit, gate change or runtime claim.
- Scope: the previously unresolved register call at `0x5824b15`, its LSDA
  predecessors, and the initialized attachment suffix it releases. All VAs
  below are original ELF VAs; ends are exclusive.

## New result and overlap

The previous register-edges packet deliberately left this call open because
normal-flow analysis could not distinguish cleanup from fallthrough after a
nonreturning allocation-failure call. This packet independently parses the
actual FDE and exception table, introduces exceptional call edges, authenticates
the allocation-failure boundary and the unwind import, and resolves the call:

`0x5824a6b --exception--> 0x5824ac0 --> 0x5824b15 (call r12)`

At both the landing pad and the call, the only reaching r12 definition is
`0x5824a45: mov r12,[0x64e4cb8]`. The slot has relocation type 8
(R_X86_64_RELATIVE), addend `0x5a8e7c0`. Thus this is the same payload release
helper as the ordinary error-cleanup call, not an element decoder callback.
The helper identity/Arc interpretation was already established in the preceding
packet and is credited to it; the new evidence is the exceptional binding.

The successful single fetch advanced origin/main to the revision recorded in
freshness.log. Searches reviewed ClientBlocks success grammar, decode ownership,
attachment-reader-state, attachment budget, metered composition, vec-decoders
wave3, and the new serialization-unwind-wave3 packet. The latter covers thirteen
other registered serialization windows, not this FDE. The local predecessor
packet is not yet in the fetched main; it was retained intact. The seed catalogue
has no inferred address seeds. Existing reconstructed vector code and allocation
ownership are not claimed anew. No shared registry is changed.

## Exception table and ownership

The authenticated FDE is `0x5824840..0x5824b5b` (795 bytes, 195 decoded
instructions), with LSDA at `0x3d1168`. Its 61 meaningful bytes contain nine
call-site rows; the following alignment bytes are excluded. The LPStart encoding
is omitted, type-table encoding is 0x9b and call-site encoding is ULEB128.
The parser checks every range and landing pad against instruction boundaries.

| Throwing call | Landing pad | Action | Resource state on this route |
| --- | --- | --- | --- |
| 0x5824985 | 0x5824b42 | cleanup (0) | element callback; drop initialized vector |
| 0x58249d4 | 0x5824b20 | cleanup (0) | growth; release pending element, then initialized vector |
| 0x5824a6b | 0x5824ac0 | cleanup (0) | release failure; drop remaining initialized suffix |
| 0x5824aaa | 0x5824b40 | cleanup (0) | charge-check panic route; drop initialized vector |
| 0x5824b15 | 0x5824b1a | 1 | secondary cleanup exception route |
| 0x5824b32 | 0x5824b3a | 1 | secondary cleanup exception route |
| 0x5824b48 | 0x5824b55 | 1 | secondary cleanup exception route |

Action 1 points to signed filter -1, next-action zero; the exception-specification
list is empty. All three corresponding landing pads call slot `0x64df4c0`,
relocated to `0x1680cab`. This establishes their common destination; this packet
does not reconstruct the personality or termination implementation.

The table's two no-landing rows are retained, including the allocation-failure
call at `0x5824aba`. That call uses `0x64df498 -> 0x141e264`. Its 21-byte FDE
has two forward paths, neither containing a return, followed by an explicit int3
at `0x141e279`. Even if its calls return, control reaches that trap rather than
returning to the vector. The checker includes this adjacent byte explicitly and
does not count it as part of the FDE. This removes the spurious normal edge into
`0x5824ac0`. Two other nonreturn boundaries bind through the actual PLT relocation
to `_Unwind_Resume`; its ABI contract is an explicit external assumption.

For initialized length n and current release index i, the normal cleanup loop
holds r14 = allocation_base + 72 + 40*i and r15 = 1 - n + i. The current Arc
slot is [r14-40], at element offset 32. If that release unwinds, the landing pad
negates r15: n-i-1 elements remain, starting at [r14], the next element's Arc
slot. It advances by 40 and decrements the remaining count. The throwing element
is not revisited. Zero initialized length bypasses the first loop; a throw on
the last element skips the suffix loop. After the suffix, the nonzero-capacity
arm releases the vector storage with size capacity*40, then resumes unwinding.
These are instruction-backed resource-state observations, not execution tests
of a destructor that actually throws.

## Replay and evidence

From repository root, with hydrated target, Python, Capstone and pyelftools:

```sh
python3 -B research/work-items/RE-005-i3929-serialization-ownership-exception-edges/check.py
sha256sum -c research/work-items/RE-005-i3929-serialization-ownership-exception-edges/MANIFEST.sha256
```

`--write` regenerates observations.json and selected-instructions.tsv. The checker
uses the repository's actual FDE parser, not unwind-start-only indexing.
observations.json records code/FDE/LSDA extents, file offset, hashes, every
call-site row, exception call edges, tool version and twelve arithmetic
boundary cases (first/middle/last at lengths 1, 2, 7, 0x6666 and 0x6667).
selected-instructions.tsv keeps only relevant calls, cleanup instructions and
the allocator-failure helper, not whole-node dumps. MANIFEST.sha256 authenticates
all authored evidence.

Eight controls bypass whole-image hashing and challenge the analysis:
wrong release slot; fabricated allocator fallthrough; fabricated unwind-resume
fallthrough; callback exception redirected into the suffix cleanup; omitted
release exception edge; truncated LSDA; truncated FDE; wrong call register.
Normal-only flow with explicit nonreturn boundaries does not reach 0x5824b15;
adding the authenticated LSDA edges does, with a singleton r12 source.
The unwind-resume control checks edge structure, not r12 provenance: that
fabricated edge alone preserves the same r12 source.

`make doctor verify` passed before authorship; verbose output remains under
work/worker3-followup-doctor-verify.log and its tail/hash are in offline.log.
Focused checks passed after regeneration and on replay. Full suite/catalogue
remain assigned to the coordinator. No inventory or literal interpretation was
changed, so make reproduce was not needed. No builds were run.
Initial checker development exposed an incorrect LSDA padding expectation and
an overstrong expectation that unwind-resume fallthrough would change r12;
both were corrected against raw bytes/graph evidence, not suppressed.

## Assumptions and remaining gaps

The graph conservatively joins all conditional branches and treats all calls
in protected ranges as potentially throwing. SysV callee-saved r12 preservation
and its restoration by conforming unwinding, immutable loader-established slots,
and the nonreturning _Unwind_Resume ABI are explicit assumptions. Dynamic
interposition, signal recovery from int3, arbitrary context modification and
whole-program exception behavior are outside this model. This packet proves a
conditional static binding; it does not establish that the release helper can
actually throw.

No source comparison, normalization masks, complete helper closure, personality
reconstruction or whole-ELF equivalence is claimed. The prior packet's thirteen
selected register calls now have scoped static bindings, but this is not a
denominator for all serialization calls. Next: resolve the complete initialized
vector destructor at 0x57d8340 and its own LSDA, especially the difference between
dropping a pending element and a fully inserted element on growth failure.
