# RE-001 #18080 — When can a nested throw reach the outer failed check?

Storage / RocksDB Sync and SyncInternal. Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Working revision `bf0b6c52c71f6d5f305c68fe50a6473abfba1e80`.

## Offline replay

From repository root with Python 3.12.3, assertions enabled, Capstone 5.0.7.
The import runs the parent hot checks and verifies the artifact digest.

```bash
u=research/work-items/re-002-node115-rocksdb-writable-file-writer-sync-115/i18080-canary-paths/nested-guards/unwind
(cd "$u/.." && sha256sum -c MANIFEST.sha256)
python3 -B "$u/trace.py" > /tmp/i18080-trace
cmp "$u/trace.log" /tmp/i18080-trace
(cd "$u" && sha256sum -c MANIFEST.sha256)
```

## Observation

Previously the outer walker injected a throw directly at 0x60528ef.
The log now joins the two hot call-site tables at 0x41e707 and 0x41ea39
to their FDEs and decodes both cold bodies, [0x604c828,0x604c8f5) and
[0x60527a6,0x60527fd). Text and PLT VA minus 0x1000 gives file offset.
FDE, LSDA and relocation coordinates are file offsets equal to VA.
No normalization. All 23 inner call instructions covered by table ranges
map to ten distinct cleanup pads. These include 0x604cc83, 0x604d1a0
and 0x604d1ea, which all select 0x604d45f.

Exploring both sides of cleanup conditions from each pad gives only
two endpoints. A mismatch at 0x604c8ab calls __stack_chk_fail through
0x604c8d5. Equality resumes at 0x604c8b0. The PLT index 1 and GOT
0x64ee178 agree with the _Unwind_Resume relocation. Substituting the
hot check for this cold check fails the endpoint assertion.

On propagation to the caller, 0x60528ef selects 0x60529e2 and then
0x60527cc. Of four paired guard settings, only inner equality followed
by outer mismatch reaches the outer failure at 0x60527f8. Both equal
resume twice. Either inner mismatch stops before the outer check.
The virtual query at 0x60528d3 selects the same outer pad directly.
Flush at 0x60528a6 has zero pad.

## Interpretation and limits

For the nested throw followed by an outer mismatch, both call flags
are true even though the inner call never returns. The outer status
move and subsequent writer stores are skipped. For a query throw only
Flush has been entered among those two calls. This distinction relies
on call history and cannot be recovered from the final pad alone.
Assumes normal cleanup helper returns and ordinary exception propagation.
Table membership does not prove that a call can throw or that all
branches are feasible. No claims about callback side effects, actual
virtual targets, Rust equivalence or coverage gates. No registration.
Next check the integrated model against the paired throw cases.
