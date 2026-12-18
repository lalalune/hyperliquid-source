# RE-007 #3916 · ReferenceOracle JSON error cleanup

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Baseline 5af6fd5a21. Which concrete value does the JSON reader destroy
when the closing delimiter fails after constructing the fields?

## Evidence

The ReferenceOracle reader [0x1f053d0,0x1f073ac) at +0xfa3 uses
descriptor 0x6422418 for the type text at 0x5d4ff1. The
[existing configuration comparison](../RE-007-risk-oracle-configs-json/)
identifies its two calls to 0x1f39a30. At +0xea2 it copies 0x98 bytes,
calls 0x1d77b70 and saves RAX in R15. The second copy at +0xec8 places
the value at stack +0xd0. After testing the high-bit-plus-one error tag
at +0xede and R15 at +0xf25 it passes that address to 0x1db52c0 at
0x1f06302. This is consistent with destroying an already constructed
ReferenceOracle on an end_map error. [offline.log](offline.log) has
the complete reader, raw call slice and independent drop comparison.

The callee spans [0x1db52c0,0x1db54e0), FDE 0x10b95a0 and LSDA
0x1cb124. The tree and deque cleanup at +0x19 and +0x23 call
0x247ce70 and 0x24fb480. The deque capacity is multiplied by 72.
The next two loops call 0x2441210 and 0x24500a0. The tail jump at
+0x18e selects 0x2471a30. The landing pads use 0x1db6a80, 0x1db8050
and 0x1db5290, which reference those same three targets in order.

[run.sh](run.sh) builds the established MIT locked JSON probe with
the [config types](../RE-007-risk-oracle-configs-json/lib.rs),
[fields.rs](fields.rs) and [entry.rs](entry.rs). The root retains
the StrRead instance and the time map's owning iterator. The nested
types model layout only. The 20-byte keys and time, value and duration
models do not establish the actual wire formats or validation rules.
The default ThinLTO run produced a 541-byte cleanup. With an import
limit of 75, rustc 1.95.0 emits the full 544-byte
`core::ptr::drop_in_place<ReferenceOracle>`. Original build settings
are unknown. This provides type evidence missing from the caller-only
classification in the [ownership inventory](../RE-001-node115-function-owners/).
Following the risk configuration packet, register only the instantiated
rust-core dependency in the risk shard. No first-party credit.

## Comparison and limits

Two separate builds must agree on the reader and drop bodies, symbols,
relocations, decoded frames and eight child comparisons. The first
[record](records.json) retains full symbol names. A separate checkout
changed the v0 crate disambiguators for json_struct_readers and small_map
and LLVM's numeric suffixes. Across checkouts the verifier compares
those identifiers by first-occurrence index, preserving their reuse
pattern. All other fields and the object bytes must match exactly. [drop.bin](drop.bin)
matches 493 of 544 bytes raw and 484 of 484 outside the 15 four-byte
PLT32 or GOTPCREL fields in [records.json](records.json). All 544 match
after S+A-P placement with A = -4. The two GOT targets and the unwind
jump slot are checked against dynamic relocations. CIE, CFA, LSDA,
personality, filters, types and call-site rows agree. One low-bit flip
per byte, both shifts and all 15 symbol substitutions fail placement.
Only the mask accepts the 60 in-field mutations.

The tree, deque and three landing-pad drops qualify outside relocations.
The time iterator at 0x2441210 differs in 769 unmasked bytes. The config
iterator at 0x24500a0 is 958 versus 938 bytes. The final tree drop at
0x2471a30 differs in 14 unmasked bytes. No child earns another window.
The caller remains unmatched at 8083 versus 8156 bytes despite 58 LSDA
rows in both builds. Next compare the map value reads at +0x3b0,
+0x5df and +0x643 and the stack slots around the +0xede test.
Transitive callees, data and whole-image identity remain open.

## Reproduce

At the repository root with rustc and Cargo 1.95.0, Python 3.12,
Capstone 5.0.7 and pyelftools 0.33. Both binaries remain unexecuted.

```sh
p=research/work-items/RE-007-risk-reference-oracle-json-drop
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/run.sh" >work/ref-json-drop.log
cmp "$p/offline.log" work/ref-json-drop.log
python3 -B "$p/register.py"
make verify catalogue-check
```
