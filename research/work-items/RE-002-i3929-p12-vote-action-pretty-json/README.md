# RE-002 · serde_json writers of VoteGlobalAction, indented JSON

Issue #3929, part vendored-crates-p12. Linux x86-64 artifacts/node/115/hl-node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. Addresses are original ELF virtual
addresses. The captured node was only read, never executed.

## Result

The harness compiles to bodies that equal 603 whole .text functions outside their relocation fields (records.json).
This packet registers the 8 that no other packet holds: 7,186 bytes, 6,660 of them raw-equal, from 4 distinct
compiled bodies. No function is raw-equal in full.

| Functions | Windows | Bytes |
| --- | ---: | ---: |
| called directly by a copy of the VoteGlobalAction writer | 7 | 6,954 |
| a serde_core generic with no established caller here | 1 | 232 |

All 8 are generics of serde_json 1.0.154 or serde_core 1.0.229 and carry the dependency tag. No first-party
function is claimed. The three copies of the enum writer itself (0x28f20d0, 0x46b9320 and 0x53bda70) do **not**
match and are not registered.

Already registered: 74 more of these records were registered by RE-002-node115-harness-rematch-02 shortly before this
packet, from the RE-010-i3912-direct-action-serializers harness, with labels such as: type not identified, 13 of 18
references agree, 3 differ. In the records here every checked string of those functions agrees, and the enum writer
calls them as named variant writers (for example 0x2832520, variant JJ). They get no credit here.

## First-party census replays

Every accepted replay must have an exact body and span match plus one selected
registry owner whose `prior_candidate` points back to the same census record.
The following three spans also crossed registry-shard ownership, so they carry
explicit owner/evidence pins in addition to that general lineage check.

Records 120, 5 and 164 exactly repeat unlinked source bodies already measured by
the first-party Serialize census, Wave 2 and Wave 3 respectively. Their spans are
`0x269b490..0x269b61a`, `0x23ccbc0..0x23ccd0e` and
`0x2898530..0x28987d5`. They remain observations in this packet, not additional
registrations or comparison credit.

The sole selected registry owners are `node115-fp-ser-risk-269b490`,
`node115-fp-ser2-risk-23ccbc0` and `node115-fp-ser3-risk-2898530`, all using
RE-007 comparison evidence and retaining the corresponding census record as
`prior_candidate`. `vote_replay.py` binds each exception to the exact packet,
record, span, source and target hashes and that single owner. Changed extents,
bodies, packet labels, vote metadata or registry lineage fail closed. Generation
in the census packets continues to reject every occupied range.

## What the code shows

RE-010-alt-action-serializers writes this enum only inside the tagged Action enum. In #115 it is also written
on its own: from a struct with the keys N and Q (0x28992c0) and from a map (0x25641d0). Two choices decide
whether these functions come out as in the target:

- The enum must be in another module than its payload types. Together in one module, the payload writers are
  built into serialize_newtype_variant. Apart, they are called, as in the target.
- The JSON writer needs integer map keys and a second output type. Otherwise the integer writer is built into
  serialize_u64 and the number variants differ.

Variants used once have their name built in, and that string is checked. These types follow from the code:
Q and nnn hold options of different number types (with one type they share a function), and the number of jj is
loaded after its key is written. The RE-010 crate has other types for Q, X, jj, kk and ZZ; it was not changed.

## Checks

- Every string literal and jump table that an operand refers to must agree (889 operands). Another 5,036
  operands (calls, panic locations, data with relocations) are only recorded.
- Within each copy of the enum writer, one source callee must be one target function. One exception is reported:
  the integer writer of itoa 1.0.11 exists twice in the target, at 0x4dfe400 and 0x50fc010.
- Caller attribution comes from direct calls and tail jumps in the target, not from names.
- A second clean build gives the same records and bodies (offline.log).

## Not matched

0x2834a20 (993 bytes), 0x28355d0 (931) and 0x2837720 (1,029) and their copies. Each is also called from the
writer of a payload type (0x28dc570, 0x28e4b90, 0x290fc40 or 0x2915860). The first and the last take their
value by reference and load it after the key is written.
Inference: they are kept general because callers in another module use them.

## Build

rustc 1.95.0, x86_64-unknown-linux-gnu, opt-level 3, overflow checks, ThinLTO, at most 3 and 5 codegen units.
All dependencies are vendored trees of this repository. The build goes through the symlink
/tmp/node115-re002-p12-vote-action-pretty-json, because crate names depend on the checkout path.

    P=research/work-items/RE-002-i3929-p12-vote-action-pretty-json
    python3 $P/rebuild.py                     # replay
    python3 $P/rebuild.py --build work/vote   # compile in a new directory and require the same result
    python3 $P/summary.py
    python3 tests/test_p12_vote_action_pretty_json_115.py
