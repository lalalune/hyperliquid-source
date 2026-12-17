# RE-005 · Validator vote and outcome drop glue

Issue #3912, action-wire. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base revision `44021b4547a77789dbe78e88ca2501a922a83020`. All addresses are
original ELF virtual addresses. Analysis was static. Neither captured executable ran.

## Question and evidence

Can the vote drops withdrawn by the [callee audit](../RE-005-node115-reuse-callee-audit/README.md)
be rebuilt with their own outcome destructors? The old shared candidate's outcome drop
was 789 bytes. The six cases below tail-call three other shapes. One of those callees
was itself missing from the registry.

| Vote FDE, 82 bytes | Incoming instruction | Outcome FDE | Bytes | Build feature |
| --- | --- | --- | ---: | --- |
| 0x46ee610 | 0x47304ee | 0x46edf20 | 1189 | default |
| 0x4dfaa10 | 0x4d59bf5 | 0x4dfa0f0 | 1189 | default |
| 0x50f1e70 | 0x50f1311 | 0x50f1840 | 1189 | default |
| 0x53dccf0 | 0x53dbfd1 | 0x53dc6c0 | 1189 | default |
| 0x4c34ad0 | 0x4c30484 | 0x4c340e0 | 1077 | settlement |
| 0x563cb50 | 0x54cadaa | 0x563c200 | 1013 | question |

Each vote reads the first word and maps the nested outcome niche to switch
index 5. The six signed table entries land at offsets 55, 76, 55, 55, 55 and
77. At 55 the code checks capacity at +8 before freeing the pointer at +16
with zero flags. Offset 76 returns and 77 tail-jumps to the outcome destructor.
The inferred correspondence to D, Q, C, P, G and O follows the existing
`ValidatorL1VoteAction` in `src/node115-alt-trading-action-deserialize/src/vote_global.rs`.
The E case takes the out-of-range return. This tests cleanup layout only.

## Implementation and comparison

`src/main.rs` keeps drop pointers for the actual decoder types and a map with the
same settlement key. Without the map, the nested B-tree destructor was 167 bytes
and called `drop_key_val`. With it the 179-byte build contains the 152-byte key stride
and calls the key destructor directly, as in the target. Keeping the separate
settlement or question drop pointer changes which fields LLVM inlines.
These are reproduction settings. They do not identify the original build graph.

The seven new windows comprise the six votes plus 0x563c200. All carry the
`rust-core` dependency tag. Zero raw-equal, seven relocation-qualified, zero
unmatched among these seven. 1,341/1,505 raw bytes agree and 1,285/1,285 outside
the 55 four-byte operands. Three additional vote copies share the default build
offset. Every source byte in `bodies.bin` comes directly from a linked STT_FUNC.
`records.json` retains raw difference offsets, build and target hashes, masks,
caller sites, destination checks, switch entries and unwind bytes.

The compiled ELF retains RELA. The stripped target's static relocation kinds
are inferred from the matching instruction encodings and resolved destinations.
Vote offsets 42, 72 and 78 are respectively PC32 switch base, GOTPCREL
`_rjem_sdallocx` and PLT32 outcome branch. The verifier checks each switch word,
the actual RELATIVE entries in both GOTs, and the full direct callee instructions
outside their own relocation fields. For 0x563c200 the same checks cover all 37
operands, including the 12-way switch and the `_Unwind_Resume` JUMP_SLOT.
The cleanup panic binding uses the existing `node115-std-1680cab` identification
through GOT slot 0x64df4c0. No lower-partition body is reconstructed.
The 165-byte allocator comparison uses the [native census](../RE-002-node115-native-libs-wave3-tls-census/README.md)
stats and profiling settings. Its TLS and three address fields are separate
from the registered masks. CFI instructions and LSDA bytes agree. CIE personality
addresses and FDE link fields are excluded from this metadata comparison.

## Reproduce

From the repository root on Ubuntu 24.04 x86-64 with Python 3.12, pyelftools 0.33,
GCC 13 and rustc 1.95.0 (59807616e 2026-04-14), run

```sh
p=research/work-items/RE-005-node115-wire-high-vote-drop
python3 "$p/verify.py"
python3 -m unittest -v tests.test_wire_high_vote_drop_115 tests.test_action_wire_reuse_callee_audit_115
python3 tools/byte_window_overlaps.py
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The two clean builds use separate initially empty Cargo homes and target directories
under ignored work/. Each builds the four feature configurations offline from the
lockfile, Rust 2021, ThinLTO, opt-level 3, 16 units, overflow checks and
tikv-jemallocator 0.6.0. See `offline.log` for commands and controls. The probe
has no Rust unit tests. The decoder crate supplies six. The packet tests run
without a compiler.

## Limits

Corrupt extent, kind, opcode, table word and displacement controls fail on replay.
Two more votes remain withheld. Their 1,061-byte outcome drops at 0x5956750 and
0x5b24a50 match outside operands with the keywords feature, but the 644-byte
template destructor at branch offset 0x12c differs at 407 and 208 unmasked bytes.
The remaining 990, 1,086 and 1,252-byte outcome cases also remain open in this
packet. The next question is which template map representation matches those
644-byte helpers. No transitive dependency closure is claimed. In particular,
second hops from 0x46edf20 below the partition are recorded as external.
No full component denominator, signing behavior, data closure or gate change follows.

### Checkout independence

The first pair of builds agreed locally. In a separate checkout the same
registered functions had identical bytes, while Cargo's external path
dependencies changed Rust symbol hashes and the order of some unregistered
helpers. This blocked a full records replay. The verifier now stages the
unchanged lockfile and links the probe and repository source trees into a
temporary workspace. It spells the existing path dependencies relative to
that workspace and excludes the linked input tree from workspace membership.
The compiler, features, source and comparison rules stay fixed. All raw
operands and helper addresses remain in the comparison. The verifier still
requires exact equality for both output files.
