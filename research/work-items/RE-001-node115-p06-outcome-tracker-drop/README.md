RE-001 (foundation part 06, #3906): drop glue of the outcome tracker state record on node #115

Target: Linux x86-64 `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static only. Every number below is in [offline.log](offline.log) or in [census.json](census.json).

## Result

Three complete #115 FDEs, `0x302fa40`, `0x3d11ee0` and `0x3f42440` (1,243 bytes each, same shape `8809f5a042`), equal
one rustc 1.95.0 ThinLTO body of `core::ptr::drop_in_place::<OutcomeTracker>` in every byte outside the relocation
fields: 3 windows, 3,729 bytes, 3,155 of them raw-equal. A one-bit flip outside the relocation fields is refused for
each window (self-test refusals 3).

## Observations (from #115)

- `0x302fa40` is called by the `SpotMeta` drop at `0x3026b87` (registered by RE-007-risk-spot-meta-drop, whose README
  names `0x302fa40` as the OutcomeTracker drop it could not yet reproduce: 1,071 against 1,243 bytes) and by the
  OutcomeTracker MessagePack visitor at `0x3171450`.
- The first field dropped (+0x120, an L1Map with 0x98-byte rows) walks its map arm through an out-of-line
  `btree_map::IntoIter::drop` (`0x393e140`). The last one (the `qts` pair map) loops over its 0x78-byte buckets and
  calls the out-of-line bucket drop `0x3d94d60` (213 bytes) for each. That bucket drop walks `QuestionSpec.o` with
  `dying_next` inline and drops `QuestionSpec.so` out of line.

## Method

[build.py](build.py) runs the `prepare()` of RE-001-node115-p06-clearinghouse-drop (which itself builds on
RE-001-i3929-rust-core-p06-userstates-drop and the RE-008 state harness) and adds:

1. CONSUMERS: never-inlined by-value consumers of `BTreeMap<TemplateId, Template>` and of
   `IndexMap<Question, QuestionSpec>`. With them `btree_map::IntoIter::drop` stays shared, so `BTreeMap::drop` of the
   template map is inlined into the record drop as in #115.
2. PIN: the address of `btree_set::IntoIter<Outcome>::next` is taken. The bucket drop of `qts` then compiles to 213
   bytes, as `0x3d94d60`, stays out of line, and the Vec drop of `qts` is inlined into the record drop.

Each edit closed a separate part of the gap in scratch builds; offline.log holds only the full build and the control.
[census.py](census.py) is the census of the clearinghouse-drop packet with the OutcomeTracker symbol and addresses.

Negative control (offline.log): `build.py --control` (the clearinghouse-drop build) compiles the drop to 1,071 bytes,
the size RE-007-risk-spot-meta-drop reported, and matches none of the three.

## Inference and limits

- Only the drop-relevant layout of `OutcomeTracker` is tested; field types are the RE-008 reconstructions.
- The two consumers and the pin are build devices that reproduce rustc inlining decisions, not claims about
  functions of the node.
- `0x3d94d60` also equals the bucket drop of this build outside relocations in a scratch comparison that is not
  logged; it is already registered by `dep-rust-core-drop-glue` and is not claimed here.
- Relocation fields are masked; callee families are checked by the RE-008 operand check. No linked image is claimed.
- Compiler-generated drop glue of a project type: registered as `foundation` with dependency `rust-core`. No gate
  changes.

## Reproduce

    python3 build.py WORK
    python3 census.py --verify WORK/target/x86_64-unknown-linux-gnu/release/deps
    python3 build.py WORK-neg --control
    python3 census.py --probe WORK-neg/target/x86_64-unknown-linux-gnu/release/deps
    python3 tools/run_tests.py --only tests/test_node115_p06_outcome_tracker_drop.py
