# RE-001 #18080 — Does a Sync throw clean up an already copied result?

Storage / BlobLogWriter, Linux x86-64 #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `2d9d18be205177f47349cd8fb2b603c503b1603c`. Static observation.
Replay from root using Python 3.12.3 with assertions and Capstone 5.0.7.
Keep only the new output following the imported hot and unwind checks.

```bash
set -eo pipefail
d=research/work-items/re-002-node115-rocksdb-writable-file-writer-sync-115/i18080-canary-paths/nested-guards/blob-caller/cleanup
python3 -B "$d/cold.py" | sed -n '/^LSDA 0x40e019 /,$p' > /tmp/i18080-cold
cmp "$d/cold.log" /tmp/i18080-cold
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

The hot packet stopped at normal edges. FDE 0x13e2b74 points to LSDA
0x40e019. The Sync call at 0x5e261ac selects 0x5e262b8, jumping into
the cold FDE [0x5e260da,0x5e2610f) at 0x5e260e8. That skips both
the status copies and the conditional call with output+8's pointer.
The later indirect call at 0x5e261df selects 0x5e262ac instead,
entering at 0x5e260da and testing that pointer. Substitution of this
second pad for the first fails the range check. Both cleanups call
0x5d50030 with RSP+32 and check RSP+104. Text VA minus 4096 gives
file offset. FDE and LSDA offsets equal VA. No masks.

For a covered SyncInternal throw, mask bits 0, 1, 2 denote mismatches
in SyncInternal, Sync and BlobLogWriter respectively. Eight masks yield
four distinct terminal sequences. In mask 2 the inner frame resumes,
then Sync fails before the caller cleanup can run. Mask 4 instead
reaches that cleanup and fails there. Assumes ordinary unwinding across
these frames and returning cleanup helpers. The imported trace checks
the two terminal PLT bindings. No runtime, concrete virtual dispatch,
compiled equivalence, registration or full gate claimed. Remaining
question is which concrete receiver can take the indirect throw edge.
