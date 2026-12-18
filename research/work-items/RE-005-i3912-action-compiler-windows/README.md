# RE-005 · #3912 · Compiler output for the Action dispatchers and payloads

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Evidence

- Change types: non-ui
- Test results: [Offline replay and controls](validation.txt) on `c6aea93ba7c9daa7181f60b3b2fa874d5e3b010b` with the changes here. Includes the failed first restoration, inventory checks and focused tests. An unrelated L1 shared-unwind manifest failed on this base.
- Proof of change: [Comparison](comparison.json), [historical registry entries](historical.json) and [replay](verify.py). Of 346 historical entries, 343 now use untouched compiler output, with 270,477 raw-equal bytes of 310,730. Every one of the 268,522 bytes outside the 10,552 recorded relocation fields agrees. Zero full raw matches. Three reused copies are withdrawn.
- Runtime logs: [Static analysis and tests](validation.txt). The captured process was never run. Paths omit the local checkout prefix.

## Why correct the earlier reports?

The [Wave 1 withdrawal](../RE-005-node115-wire-low-wave1-withdrawal/README.md)
identified a problem with treating addresses recovered from the target
as independently linked output. It applies to these six other groups
too. The predicted addresses test relationships among functions and
data in #115. Holding out a function's own bytes still uses the rest of
that ELF. The earlier 45 complete matches after placement in
[the payload experiment](../RE-005-i3912-action-payload-data/README.md)
and all eleven such dispatcher results are **diagnostics only**.

All addresses are ELF virtual addresses. The selected entries came from the six RE-005 packets with active
`placed.hex` sources in this component. The historical file is the exact
list of their registry objects in start order before this change. It
preserves every prior source, label, pointer, mask and target hash.
The earlier tests replay those predictions against this snapshot.
[The live tests](../../../tests/test_action_wire_compiler_windows_115.py)
separately reject a placed source, changed extent, corrupt fixed byte
or reintroduction of an excluded copy.

| Untouched Rust source | FDEs | Bytes | Raw-equal bytes | Relocation fields |
| --- | ---: | ---: | ---: | ---: |
| MessagePack dispatchers | 6 | 63,696 | 52,960 | 2,772 |
| JSON dispatchers retained | 2 | 19,427 | 15,796 | 928 |
| Payloads with call and data predictions | 327 | 223,497 | 198,011 | 6,735 |
| Payloads with call predictions alone | 2 | 966 | 891 | 22 |
| MultiSig and Signature writers | 4 | 1,662 | 1,494 | 48 |
| Outer MultiSig writers | 2 | 1,482 | 1,325 | 47 |

For 341 entries, recover the earlier compiler comparison, including
its complete relocation list. For the two outer MultiSig functions
use the original linked `collection.hex` and `sequence.hex` excerpts
and their emitted fields in [compiler.json](../RE-005-i3912-multisig-outer-writers/compiler.json).
Check the complete FDE, identity, target and source hashes, and that
the historical placement changed bytes only within these fields.
For the retained set the predictions gave 303,894 equal bytes, including
59 whole matches. The correction removes 33,417 bytes of predicted
agreement on those windows.

The independent fee-trial builds at `0x36ab130` still agree on the
unlinked section and 16 compiler fields. The registered comparison is
764/814 bytes, with 750/750 outside the fields. The other 50 bytes
that agreed after address prediction receive no raw-equality credit.

## Exclusions and remaining work

The first restoration exposed three pre-existing negative
[callee comparisons](../RE-005-node115-reuse-callee-audit/README.md).
At `0x2bd0ef0`, `0x4d81e00` and `0x4d89700`, respectively 83, 50 and
86 of 92 calls reach functions whose extents differ from the canonical
copy's callees. Remove all three entries (29,141 bytes) until there is
a separate compiler result with adequate call evidence for each.
None of the 74 lower Wave 1 withdrawals is reversed. The error-description
test now checks the specific historical withdrawal at `0x25f77a0`
when the live entry is absent. A fresh build there stopped at an offline
cache miss for memchr 2.8.2. Its saved comparison remains reproducible.

This review covers the six listed groups. Other packets, the remaining
call and data destinations, original linker layout, exception metadata
and full-component denominator are outside this comparison. Identity
remains open. No compiler inputs or captured artifacts were changed.

## Reproduce

From the repository root with the repository's Python dependencies available.

```sh
p=research/work-items/RE-005-i3912-action-compiler-windows
python3 -B "$p/verify.py"
python3 -B -m unittest -v tests/test_action_wire_compiler_windows_115.py
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Follow-up after the RE-001 copy search

On `83107a56f1742b32e30729f5522b424c4bab6e9c`, replaying the
[layout packet](../RE-005-i3912-alt-serializers-layouts/README.md)
found 17 registrations where that packet made 12. Commit `d1027405f6`
introduced five RE-001 records pointing to its same Rust bytes at offset
5926. A file path alone cannot distinguish the experiments.
[Before and after logs](copy-replay.txt) show the failure and both
target-backed checks. No changes to any source bytes or registry records.

The [separate copy search](../RE-001-node115-exact-copy-registration/README.md)
registers these as differing-callee copies. The 326-byte generic at
`0x4720440` calls the 266-byte function at `0x41b81b0` through displacement
+0x9e. The five alternate destinations have extents of 221, 254, 660, 470
and 484 bytes in order of increasing caller address. The layout test now
checks these against #115 and the explicit differences in the copy records.
The negative records stay available to replay the seven layouts.

RE-001 also lists the three dispatchers withdrawn from this packet, under
different IDs. The compiler test decodes the 92 E8 operands for each
pair. The 83, 50 and 86 different callee extents above are all flagged
in those records. The copy search reports further differences when it
follows references recursively. Its entries establish no new independent
build of these dispatchers. The 343-window total here is unchanged.

## OrderWire integration on 9da5207ed8

The RE-010 build in `442b0aef64` changed the compiler population from
4,114 records to 4,127. Looking up a historical array index now selects
a different address in 254 of the 330 RE-010 windows used above. The
first replay rejected the changed pointers. It also failed to load the
475 payload peers after the compiler archive grew, and the MessagePack
cancel-element reports no longer reproduced the old types.rs digest.

[Offline checks](order-replay.log) compare the old and current records
by FDE start. The hash of all 330 complete records in historical index
order agrees, including symbols, operand types, referents and section
offsets. The replay verifies this hash before accepting a moved pointer.
A control points every record at a different index. All are rejected.
The [payload peer check](../RE-005-i3912-action-payload-links/payload_links.py)
also verifies the original 693,255-byte prefix, the original address
sequence and every selected peer. All 475 peers are unchanged, although
399 moved. The [field check](../RE-005-i3912-action-rmp-fields/rmp_fields.py)
continues reading live cancel fields and reverses only the three unrelated
AssetWire edits from `df04e8870d` in memory to reproduce the old source digest. The
comparisons, earlier negative results and component gates are unchanged.

## Replaying the historical indices after the pointer repair

On `44136e308d` the compiler and payload checks failed because
`9e9ee3f885` had updated 257 serializer pointers in
[historical.json](historical.json) to the 4,127-record order. This
includes the three withdrawn dispatchers. Reusing those indices with
the 4,114-record order selected different functions.

The [replay](../RE-005-i3912-action-payload-links/payload_links.py)
checks the repaired pointers against the live start, end and compiler
body digest. It then restores the old indices in memory by start address.
The serialized result must hash to the complete snapshot at `94bd1f6ec2`.
Tests change a pointer and an unrelated ID independently. Both fail.
No archived records or comparison counts changed.

The [offline log](pointer-replay.log) includes both failures, both
snapshot digests, the replay of 343 compiler comparisons and the
first-party registry check covering the signer recovery collector.
The registry check also rejected the newly registered partial
ReferenceOracle comparison from `b7f0709333`. It now verifies the
exact 688 unmasked differences at `0x483cdf0` against the #115 bytes
and the [original comparison](../RE-007-risk-oracle-bin/records.json).
The other ten records there are controls. This adds no match or gate credit.
