# RE-001 #18080 — Which frame failed after both calls?

Storage / RocksDB Sync, Linux x86-64 node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `ee65a3bc8b5b0c6e9d574a5b27918d521ef633fa`. Static observation and
diagnostic interpretation only. From repository root on Linux x86-64 with
Python 3.12.3 (assertions enabled) and Capstone 5.0.7 run

```bash
n=research/work-items/re-002-node115-rocksdb-writable-file-writer-sync-115/i18080-canary-paths/nested-guards
python3 "$n/guards.py" > /tmp/i18080-guards
cmp "$n/guards.log" /tmp/i18080-guards
(cd "$n" && sha256sum -c MANIFEST.sha256)
```

The parent paired paths supply successful returns from both callees on
the sync-success arm. This check identifies what that assumption requires.
The direct calls at 0x60528a6 and 0x60528ef land at the two FDE starts
below. For each of three complete hot bodies the log gives raw FDE,
unmasked SHA-256, saved TLS word, comparison, branch, failure and return.
Text and PLT file offsets equal VA minus 0x1000. FDE and dynamic table
offsets equal VA. ELF coordinates come from `readelf -SW artifacts/node/115/hl-node`.

| Inferred frame | Hot VA interval, end excluded | Saved word relative to local RSP | Mismatch call |
|---|---|---|---|
| Flush | 0x6051a20..0x605257c | +0x168 | 0x6052505 |
| SyncInternal | 0x604c900..0x604d4a7 | +0x1d8 | 0x604d430 |
| Sync | 0x6052800..0x60529ee | +0x28 | 0x60529d1 |

All three have one reachable RET each. Cutting each of the five guard
instructions individually gives 0/15 reachable returns. The normal graph
takes both conditional edges and assumes calls return except the failure
import. Its PLT stub at 0x63f0d70 addresses GOT 0x64ee308. Index 0x33
selects RELA 0x16ad78, type 7, symbol 232, name __stack_chk_fail. An
in-memory one-bit displacement change selecting a neighboring slot fails
the relocation cross-check. Runtime resolution is outside this analysis.

Consequently the issue's ordinary two-call snapshot requires both inner
checks to pass before the outer mismatch. A Flush mismatch precludes
the status read at 0x60528ab. A SyncInternal mismatch precludes the
move starting at 0x60528f4 and the subsequent outer writer update.
Keep canary_ok scoped to Sync. The shared destination alone cannot
establish the call prefix. This adds two callee checks to the parent
audit without changing the historical rows or measuring Rust equivalence.
No registry request or gate. Nested callbacks and writer aliases remain
unresolved. Which inner cleanup precedes Sync's cold check on a throw?
