# RE-009 #3910 · What does the selector release on failed initialization?

Storage, Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 6f4c5183de0d0cd6555363cb39df9d6193a3db2c. Static ELF VAs.

## Evidence

Change types: non-ui

Proof of change: [Landing analysis](../scan-landings/README.md) left two
indirect receivers unresolved. The normal and exceptional calls consume
the same r15 object through slot zero. The slow call via 0x64df9f0
preserves r15 under SysV. Its landing saves the exception in rbx before
dispatch. The normal path stores the high-bit sentinel first. Its drop
has zero landing, while the exceptional drop selects action 1 and the
panic slot 0x64df4c0.

| Selector FDE start | Normal drop | Slow call | Exceptional drop | String table → destructor |
|---|---|---|---|---|
| 0x25d3f20 | 0x25d40b0 | 0x25d4b76 | 0x25d4bef | 0x6444bb8 → 0x2a01a40 |
| 0x59ffa30 | 0x59ffbc0 | 0x5a00686 | 0x5a006ff | 0x649e478 → 0x4ecddc0 |

Each 3467-byte FDE has five syntactic definitions reaching the slow
call. Three follow the direct message calls. Directory listing tag 1
takes the +8 payload to the same join, via wrapper 0x1501290, conversion
0x14cc980 and constructor 0x14cc070. Both selectors then use table
0x63fa3a8 → 0x14cb850. Type names rely on the compiled
[listing](../../RE-009-node115-checkpoint-scan-errors/listing-error-drop/README.md)
and [message](../../RE-009-node115-checkpoint-scan-errors/diagnostic-construct/README.md)
comparisons. The fifth definition is a vector pointer. Assuming a valid
nonempty accepted vector, its capacity cannot equal 1<<63. At relative
+0xa4a it branches to +0xa56. The message path through shared cleanup
instead sets r12 to 1<<63 at +0x7b7 and falls through to the error join.

## Reproduce

Test results: Python 3.12.3, Capstone 5.0.7, from repository root

    q=research/work-items/RE-009-node115-checkpoint-scan-calls/selector-receiver
    python3 -B "$q/receiver.py" | diff -u "$q/offline.log" -
    (cd "$q" && sha256sum -c MANIFEST.sha256)

Runtime logs: [offline.log](offline.log) records raw slices, FDE hashes,
definitions, forward control paths and table edges. Both selectors passed
with both table choices. All 32 code mutations and four substitutions
of the adjacent slot rejected.

## Limits

Intraprocedural analysis follows both conditional edges except the
specified capacity test. Calls are assumed to return normally on forward
paths. The exceptional edge is checked separately against the LSDA.
No claim of runtime path frequency, invalid vector handling, independent
placement or new compiled coverage. No masks or gate changes. Next
compare the inlined 183-byte destructor with compiler output.
