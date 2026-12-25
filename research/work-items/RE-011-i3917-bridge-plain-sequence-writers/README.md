# RE-011 #3917: two event-id writers of the bridge from the published rmp-serde

Component `bridge`. Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, read as data and never run.

**Question.** 0x5305ca0 and 0x53067a0 (1,470 bytes each, one element `(time, event id)` of a sequence of unknown length) were registered from
[state-sequence-writers](../RE-002-node115-state-sequence-writers/README.md), whose build adds `#[inline(always)]` to `UnknownLengthCompound::from` of rmp-serde 1.3.0. Is
the edit needed?

**Result.** No. The same harness in the same mode (`state`, 6 units) with the published crate gives both bodies, equal to #115 outside 21 relocation
fields each, and equal unwind records. `build.sh` compares the crate with its published archive before the build and with the compiled copy after it. The older control used
only the mode `exchange` with 6 units; there these two are not among the bodies.

The units of the harness decide, not those of the node, which are not known. With the published crate `state` 6, `exchange` 9 and `exchange` 10 give both;
`state` 1 to 5, 7 to 10, 12, 16 and `exchange` 1 to 8, 12, 14, 16 do not.

## Limits

- All 42 fields are read from #115 (the owner's decision of 2026-12-17). No compiled content supports them here.
- **0x413b390 stays open.** None of the builds above gives it. In `exchange` 3, where the edit gives the 1,445 bytes of #115, the published crate gives 1,455:
  `from` is inlined there too, but later. rmp-serde 1.3.1 was not tried, because it is not on this machine.
- The names of the types are those of the harness. No owner and no gate changes.

## Reproduce

    python3 -B verify.py --check
    python3 -B verify.py --self-test
    bash build.sh OUT && python3 -B verify.py --objects OUT/build/objects
