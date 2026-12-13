# RE-010 · Recovery collector and initialized result cleanup

The target is Linux x86-64 node #115, `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
This action-wire experiment is based on `043140db1f03cf49f10d462436a5f385ad28abb3`.
It addresses the stop and capacity paths left open by the
[signed envelope probes](../RE-005-node115-signed-envelope/README.md).
The public `SignedAction::recover_named_batch` builds its own vector.
The internal consumer contract is tested here without adding a way to
supply an invalid capacity or native enum to that API.

## What happens at the end of a batch?

At 0x3713300 the first three input words for the sink are its start
pointer, capacity and initialized length. The other argument supplies a
pair of pointers with stride 360 and an indirect reference to the chain
byte. The call to 0x36c2050 receives the action at +16, the byte, a
context assembled from bytes 0..16 and 328..357 and the signature at
+256. The collector checks the returned word for 419 before the unsigned
capacity check. A stop at full capacity returns the prefix. Otherwise a
full sink reaches the 34-byte consumer assertion at 0x79c49d and the
location for `rayon/src/iter/collect/consumer.rs`, line 126, column 9.
Normal appends copy all 112 bytes and commit the length before the next call.

The two call-site tables distinguish six landing pads. The instruction
model uses the actual table entry for each injected unwind. It restores
the saved caller state if an exception leaves the nested cleanup.
These probes do not invoke the system unwinder.

| Entry | When reached | Observed calls |
| --- | --- | --- |
| 0x37134d6 | Recovery unwinds | Release initialized prefix, resume |
| 0x37134ed | Capacity assertion unwinds | Release pending item unless tag 418, then initialized prefix, resume |
| 0x37134e7, 0x371351d | Cleanup unwinds during those paths | Call through 0x64df4c0 |
| 0x36d18a4 | A prefix item unwinds | Continue at the following item, then resume |
| 0x36d18da | A second prefix item unwinds | Call through 0x64df4c0 |

At 0x36d1860 both loops skip tag 418 and call 0x36dae30 in ascending
address order for other tags. The interpreter stops at the error-release
boundary. Its synthetic records contain an index, a tag and a byte pattern.
The Rust experiment generates 418 alternatives with opaque aligned payloads.
No interpretation of the payloads as valid error objects is required.
The injected stop and fault values test the consumer in isolation. No
claim is made that the real signer emits tag 419 on a valid action.

## Evidence

Change types: non-ui

Test results: [probe.py](probe.py) and [check.py](check.py) use the
repository's Python x86-64 instruction model and two clean rustc 1.95.0
builds on Linux x86-64 with edition 2021, optimization level 3 and
overflow checks. [cases.tsv](cases.tsv) records 542 cases. The independent
[Rust fixture](collector.rs) checks 537 of them, including all 418 error
tags, success, an empty iterator, a prefilled sink, early stop, assertion
and unwind. One out-of-domain tag sequence and four abort paths remain
static controls. The model additionally verifies complete payload copies,
guard bytes and chain reloads. The tests reject three instruction changes,
112 non-relocation mutations and four one-byte destination changes.

Proof of change: [records.json](records.json) preserves both FDEs, LSDA
tables, object symbol extents, bindings, hashes and raw differences.
[rebuilt.hex](rebuilt.hex) contains both unmodified object bodies. For
0x36d1860..0x36d18e0, 116/128 bytes match directly, 112/112 match outside
relocations and the complete 24-byte exception table matches. The three
PLT32 fields at +0x38, +0x50 and +0x74 resolve to 0x36dae30, the verified
`_Unwind_Resume` PLT entry and 0x36dae30. GOTPCREL at +0x7c resolves to
0x64df4c0, whose relative relocation names 0x1680cab. Each field has
width four and addend −4. This compiler-generated destructor is attributed
to `rust-core`. The repository census has a fixed dependency count that
must include this extra registered dependency for the registry check to pass.

The collector at 0x3713300..0x3713523 remains unmatched. The final
candidate has 529 bytes against 547. It keeps the chain reference in a
register and computes the context vault address in the loop. The target
spills the reference and hoists that address. Neither an aligned comparison
nor a shared mask is applied. This packet adds one normalized dependency
window, zero raw-equal windows and one unequal-extent candidate. Whole
component coverage, helper identity and linked layout remain open.

Runtime logs: [Offline replay](validation.txt) includes the target digest
and artifact hashes. Only independently compiled test code runs.

```sh
d=research/work-items/RE-010-node115-action-recovery-collector
python3 -B "$d/check.py"
(cd "$d" && sha256sum -c MANIFEST.sha256)
```
