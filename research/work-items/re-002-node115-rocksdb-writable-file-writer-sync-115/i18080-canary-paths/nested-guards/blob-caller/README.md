# RE-001 #18080 — Can BlobLogWriter publish the failed Sync result?

Storage, Linux x86-64 node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `97a5379d69f264a91bb8249acec71ea1aeb43811`. Static observation.
From the root with Python 3.12.3, assertions enabled and Capstone 5.0.7

```bash
d=research/work-items/re-002-node115-rocksdb-writable-file-writer-sync-115/i18080-canary-paths/nested-guards/blob-caller
python3 -B "$d/hot.py" > /tmp/i18080-blob
cmp "$d/hot.log" /tmp/i18080-blob
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

The parent census identified the call. This adds the full caller hot FDE
[0x5e26110,0x5e262c4), raw bytes and path ordering. FDE file offset
0x13e2b74, text offset VA minus 4096. The parent guards module checks
the ELF digest, nested checks and failure PLT binding. No masks.

Under SysV preserved-register and normal helper return assumptions,
0x5e2619a loads a byte at receiver+40 into EDX, then RSI gets the writer
from receiver+0. RDI points at caller RSP+16. At 0x5e261ac the callee
can update that writer before failing its own check. All eight structural
prefixes stop there on Sync mismatch, before the first status read.
Only with a returning Sync does the caller copy temporary bytes 0..5
and 8..15 into its output at saved RDI. Bytes 6 and 7 are skipped.
Changing the state load displacement from 24 to 25 fails replay.

The optional call at 0x5e261df doubles the paths after copying. All
16 caller mismatch paths and 16 returns include all three stores before
the caller checks its distinct RSP+104 slot. Thus the issue's snapshot
is diagnostic writer state. It cannot be read as a returned status on
Sync mismatch. Counts include both conditional edges without claiming
dynamic feasibility. No aliasing through unknown helpers is modeled.
No captured execution, compiled match, registry or gate claim.
Next check the caller landing pad for a throw that passes Sync's cold guard.
