# RE-005 #3912 · Four JSON enum callers through both error constructors

Action-wire, Linux x86-64 node #115. ELF VAs, decimal displacement
offsets. Static artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source base f0ed5512ce plus the [tag comparison](../RE-005-action-json-tags-2416260/).
No captured code or Rust harness execution.

## Independent bindings

[errors.py](errors.py) reopens the two 24-unit serde_json 1.0.152
builds from the tag comparison. For each parent require the same full
peek_error symbol in both variant_seed definitions and unit_variant.
The latter must also share its error symbol with the caller. External
bindings and complete compiler sections are checked before comparing
any of these calls. [offline.log](offline.log) retains the symbol hashes.

| Parent | Unit seed + field | Other seed + field | Parent error field | Ordered tag slice |
| --- | --- | --- | ---: | --- |
| 0x2416260 | 0x1e1fd30 +120 | 0x1dee3a0 +270 | +538 | 0x642f2b0 |
| 0x241c5b0 | 0x1e228a0 +120 | 0x1deb0c0 +270 | +504 | 0x642f1a0 |
| 0x241ddb0 | 0x1e20760 +110 | 0x1debd70 +357 | +454 | 0x642f0c0 |
| 0x25d7ab0 | 0x1e23620 +120 | 0x1deaf30 +270 | +592 | 0x6432c68 |

Five lane FDEs qualify for the 298-byte unit_variant definition.
The [prior peer evidence](../RE-005-action-decoder-peers-2416260/)
selects 0x1e3e7c0. Its +99 agrees with all eight seed witnesses
on 0x1d75420 for each parent +105. Its +227 predicts 0x1d77b20 for
each parent error. Both direct compiler helpers are 207 bytes,
against 102 and 71 respectively. Retain those negative hashes and
check the separate [RE-002 comparison](../RE-002-node115-json-reader-error-copies-link/)
for both complete definitions, including unlinked and linked hashes,
symbol roles and target extents. The identical-length copies at
0x1d75490 and 0x1d77ad0 fail all eight parent calls.

The panic operands use a locality hypothesis inferred after looking
at these four callers. Find each tag slice through its visitor or
both inlined seeds. Check all names and lengths. Among relocated
locations with matching serde_json path suffix, line and column,
choose the first above this slice for each source coordinate. The
45 read.rs 570:9 candidates and 21 de.rs 1882:17 candidates select
0x642fd20 and 0x64304f0 in the first three rows, 0x6433610 and
0x6433c88 in the last. Both de.rs operands per caller agree.
Every second-choice address fails. Absolute source paths differ.

## Comparison and limits

The original unlinked results in the tag packet give 2,587 of 2,899
bytes equal, all 2,583 fixed bytes equal, four relocation-qualified
and zero raw-equal functions. Starting with the existing diagnostic
placements at 2,819 equal bytes, resolve 8 PLT32 and 12 PC32 operands
as destination minus field VA minus four. [comparison.json](comparison.json)
records all 2,899 bytes equal after placement, zero remaining masks.
Flip byte zero and each new field separately. All 24 changes fail.
This is conditional on the preceding comparisons, including the
earlier drop and table choices. The constructor references combine
evidence across builds. No single linked executable is reproduced.
No registry, dependency, unwind or gate credit. Whole-ELF and data
placement remain open. Next resolve the five remaining operands of
unit_variant, including fix_position at +275.

## Reproduce

Use the locked tag harness on Linux x86-64 with Rust 1.95.0, ThinLTO,
opt-level 3, overflow checks and save-temps. The raw inputs are
[objects.json](objects.json) and the prior tag and peer packets.

~~~sh
p=research/work-items/RE-005-action-json-errors-2416260
t=research/work-items/RE-005-action-json-tags-2416260
for d in work/errors-one work/errors-two; do
  bash "$t/build.sh" "$d" 24 152
  python3 -B "$t/tags.py" --older --objects "$d/target"
  python3 -B "$p/errors.py" --objects "$d/target"
done
python3 -B "$p/errors.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B -m unittest tests/test_alt_action_deserializers_115.py
make verify catalogue-check
~~~
