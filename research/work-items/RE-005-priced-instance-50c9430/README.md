# RE-005 #3912 · Compact PricedTemplateInstance at 0x50c9430

Action-wire, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base e8398345f8. All addresses are ELF VAs. Static comparison only.

## Observations

The [OutcomeDeployOperation writer](../RE-010-node115-action-wire-owned-inventory/)
at 0x50c5a90 calls the .text FDE [0x50c9430, 0x50c9865) at
0x50c6024 and 0x50c6a48. The callee opens a JSON object, escapes
id, the slice from offsets 8 and 16, and keywordToValue. The test at
0x50c95b7 distinguishes a tree iterator from ring slices with a stride
of 48. It calls 0x5045cf0 with the iterator at rsp+24. On success
0x50c9685 advances the record by 24 and calls 0x506bee0 with
deployerFeeScale. Either nonzero return skips the closing brace.
0x50c96a9 and 0x50c96b0 guard that brace by the compound tag and
state. The capacity checks include eleven reserve paths.

## Reconstruction and comparison

The field order and observed accesses support the
[PricedTemplateInstance](../../../src/node115-alt-trading-action-serialize/src/outcome.rs)
interpretation. [probe.rs](probe.rs) uses Text for both string-sized
fields, L1Map for the pairs, and a serde_json compound for the final
field. The original nominal types and codegen partition are inferred.
[vec.rs](vec.rs) retains the vendored escape loop and specializes
single-byte appends. It reserves one slot, saves the post-reserve
length, initializes that slot and only then publishes the new length.
A control using [slice extension](../RE-005-template-instance-50cb970/vec.rs)
reloads the length after writing the opening brace and generates 1,054
bytes. [offline.log](offline.log) includes this rejected control.

Two independent locked builds give the same STT_FUNC, fields, helpers
and unwind records. [bodies.bin](bodies.bin) retains the unplaced
object. 1,012/1,077 bytes agree raw and all 1,001 bytes outside the
three PC32 and sixteen PLT32 fields agree. One relocation-qualified
writer, zero raw-equal writers. CIE and CFI agree apart from placement.
Neither side has an LSDA. No indirect or vtable operands in this writer.

[census.py](census.py) withholds the entire FDE with both 00 and ff
before resolving operands. The compact instance at 0x50cb970 supplies
two keys, escape, sequence and reserve. The pretty sibling at 0x50c9a90
supplies the fee key at 0x50c9caa and settlement supplies the named
field call at 0x50bfecd. Applying each signed rel32 predicts the linked
bytes for diagnosis only. A one-byte change to each destination, endpoint
corruption, a missing mask and both adjacent extents fail. [census.json](census.json)
retains the relocations and same-build helper bytes.

The 552-byte escape helper qualifies. The sequence (1,516 vs 1,716),
named field (660 vs 532) and reserve (127 vs 142) differ. The call
destinations are established independently of these size mismatches.
No helper or twin credit. Original helper implementations, data placement,
the enclosing operation and whole-ELF identity remain open. No gate change.
Next test the same append specialization in the pair loop at 0x5045cf0.

## Replay

Repository root, Linux x86-64, rustc and Cargo 1.95.0, Python 3.12,
GNU binutils 2.42. [build.sh](build.sh) uses the RE-010 harness lock,
private copies of serde_core and serde_json with inline hints, ThinLTO,
overflow checks, 13 dependency and two binary codegen units. It only
compiles the probes. No captured or probe executable is run.

```sh
d=research/work-items/RE-005-priced-instance-50c9430
bash "$d/build.sh" work/pri15a
bash "$d/build.sh" work/pri15b
bash "$d/build.sh" work/pri15control control
python3 -B "$d/census.py" --builds work/pri15a work/pri15b > work/price.log
python3 -B "$d/control.py" work/pri15control >> work/price.log
diff -u "$d/offline.log" work/price.log
python3 -B "$d/census.py"
(cd "$d" && sha256sum -c MANIFEST.sha256)
python3 -B tools/byte_window_overlaps.py
```

For initial registration add `--write --register` to the two-build census
and run `make catalogue`. Registration emits an extra status line.
