# RE-002 #11389 · NewFeeSchedule StrRead in the second executor band

Foundation dependency vendored-crates. Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Working revision 7f21f18d2f99514a8d8d5c84635931ecb883bada. Static only.

## Evidence

Proposed replacement for node115-i3929-hse2-1d73fc0, ELF VA
[0x1d73fc0,0x1d740fb), FDE 0x10ae990. Preserve the prior 1.0.120
from_trait candidate at offset 23468 of RE-002-i3929-harness-same-extent-wave2/bodies.bin.
It matches 211/315 raw, 207/279 fixed. Its first call field begins at
+72 versus +74 here. The retained [fee probe](../../RE-005-i3912-vote-fee-json/README.md)
bodies.bin offset 0 length 315 and census.json records[0].relocations
give **284/315 raw and 279/279 fixed**. Reuse that source and those nine
four-byte PLT32/GOTPCREL fields only. No new extent or helper credit.
Both body hashes, all differing offsets, original bytes, decoded calls and
the negative comparison are in [offline.log](offline.log).

The caller at 0x28d12e1 in FDE 0x28cd7a0 passes a pair of identical
pointer-length pairs around 16 zero bytes at rsp+0x130 and tests tag 2.
The callee forwards a deserializer to 0x1e41c80. Error tag 2 skips
the 200-byte copy and whitespace scan. Mask 0x100002600 with limit 32
admits HT, LF, CR and space. Trailing input selects 0x16, calls
0x1d75420 and drops the saved value at 0x1daf420. Unwinding uses
the same drop. The deserialize_struct and drop destinations are the
registered NewFeeSchedule copies of 0x5268f00 and 0x525c120.
Both peek_error destinations have independent qualified 102-byte
records. The four GOT references and unwind PLT destination coincide
with the original fee wrapper. This supports the type assignment.
The complete caller, recursive callees, dynamic bindings, exception
tables and original feature graph remain open.

## Reproduce

Python 3.12.3, Capstone 5.0.7, GNU objdump on Linux x86-64. From root
with make fde-index output, run

```sh
p=research/work-items/RE-002-node115-i11389-a/new-fee-schedule-strread
python3 "$p/compare.py" | diff -u "$p/offline.log" -
objdump -d -Mintel --start-address=0x28d12a7 --stop-address=0x28d12f5 artifacts/node/115/hl-node
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

This rechecks retained compiler output from the linked two-build packet
(rustc 1.95.0, ThinLTO, opt-level 3, overflow checks, serde_json 1.0.152
std/raw_value/unbounded_depth, memchr 2.8.2). No new build or execution.
The replay rejects an entry flip and individual flips in all nine fields.
Base make doctor and make verify passed. Base make catalogue-check failed
at tools/byte_progress.py:498 on overlapping target windows. No registry
edits or gate requests. Next compare the full caller against the vote
executors and resolve the remaining StrRead parser difference.
