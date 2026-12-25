# RE-001 #3906 · Container destruction at 0x2315db0

Foundation, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 16a103c42a. Can the alternative branch order left open by
[the layout survey](../RE-001-node115-foundation-drop-layouts/)
be reproduced at the last transfer from [the vector row](../RE-001-foundation-record-drop/)?

## Observations

The complete .text FDE [0x2315db0, 0x2315e7b) has two direct incoming
edges in the E8/E9 scan. Both come from 0x230eae0. The normal path
jumps at 0x230eb3c and the exception path calls at 0x230eb89. The
body releases a buffer with a 32-byte stride. The capacity at +32
then selects the second path. Negation overflow at 0x2315ddc branches
to the tree at 0x2315dfb. A nonzero ordinary capacity leads to
a second sized free at 0x2315df5. The tree loop calls 0x244be40
at 0x2315e66 and repeats while the result is nonempty.

One post-ThinLTO STT_FUNC, one matching FDE, 192/203 raw and 191/191
outside three four-byte fields. One relocation-qualified match,
zero raw-identical or unmatched. CFI matches and there is no LSDA.
Both GOTPCREL fields (+0x1e call and +0x47 tail jump) use 0x64df4a0
→ 0x635de30. The PLT32 field at +0xb7 reaches a 938-byte dying_next
that also matches outside its fields. Helper bytes receive no credit.
All addends are -4. No vtable or other data operand observed.

## Interpretation and controls

[p.rs](p.rs) adapts the [consensus set model](../RE-008-node115-consensus-vecdeque-iter-bytes/).
The visible prefix has a Vec of 32-byte keys, one word, then a choice
of list and BTreeSet. With list first and three codegen units the
second free precedes the tree loop. With tree first it moves to
field +0x88 and 126 bytes outside the control's relocations differ.
With list first and four units the field moves to +0x81 and 116
bytes differ. That alternative matches the other two row helpers
0x24b6d00 and 0x2784530 already registered separately. All three
candidates are 203 bytes. [Records](census.json) retain both control
bodies, relocation fields, differences and peer lists.

The enum order and compiler options are witnesses. This probe only
models the 64-byte prefix whose resources are released. The remaining
bytes in the 80-byte owner, original Rust types, allocator internals,
recursive helper identity and linked layout are unresolved. No gate
change. Only rust-core dependency credit. Next investigate the other
shared call from the three row destructors at 0x2cdb600 in its owning lane.

## Reproduce

From the repository root on Linux x86-64 with CPUs 0–4, Python 3.12.3
with assertions, pyelftools 0.33 and Capstone 5.0.7. The [build](build.sh)
uses the rustc 1.95.0 sysroot, ThinLTO, overflow checks and the MIT
[allocator model](../RE-001-foundation-map-promotion/). No linking
or probe execution. The verifier compares two builds by full object
hashes and rejects ±1 length and alignment changes and all 1,624
one-bit changes including the displacement fields.

```sh
p=research/work-items/RE-001-foundation-record-head
d=work/record-head-replay
bash "$p/build.sh" "$d"
python3 -B "$p/census.py" "$d" > "$d/replay.log"
cmp "$d/replay.log" "$p/offline.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
