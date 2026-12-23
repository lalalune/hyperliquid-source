# RE-001 #18080 — Which Sync effects precede a failed canary check?

Storage / RocksDB WritableFileWriter::Sync, Linux x86-64 node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Baseline `064bf01124a451e757d67906794a225ac110e920`. This packet adds a static
path comparison for the parent RE-002 records. It changes no live model.

## Reproduce

Run from the baseline repository root with Python 3.12.3 and Capstone 5.0.7,
without Python optimization. The optional second dataset is data only from
reviewed PR #18081. No PR module or captured executable runs.

```bash
d=research/work-items/re-002-node115-rocksdb-writable-file-writer-sync-115
p=$d/i18080-canary-paths
mkdir -p work/i18080
git show b606194845379bdefd61f2b542db11bd6c2afa57:$d/cases.tsv > work/i18080/pr.tsv
python3 "$p/replay.py" work/i18080/pr.tsv > work/i18080/out
cmp "$p/audit.log" work/i18080/out
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Omit the TSV argument to replay baseline alone. Input hashes are enforced.
Each delta lists the fields where the stored answer disagrees with the path.
A changed input byte must fail the digest check before interpretation.

## Evidence and comparison

The log retains the two raw FDEs, their LSDA bytes and selected control and
store instructions. FDE and LSDA VAs equal file offsets here. Text VAs map
to file offsets by subtracting 0x1000. Both entire ranges match parent
functions.tsv without masks, hot [0x6052800,0x60529ee) and cold
[0x60527a6,0x60527fd). See parent callers.tsv including call 0x5ddd278.
No new window registration is appropriate for node115-vendor-6052800 or
node115-vendor-60527a6.

The walker follows decoded jump operands. It supplies zero flags from the
input status, tracer, pointer and canary predicates at known branches.
It reads writer stores from decoded operands and uses the FDE-linked call
site tables for throws. Flush at 0x60528a6 has no landing pad. The virtual
call at 0x60528d3 and SyncInternal at 0x60528ef share 0x60529e2 and the
cold check at 0x60527e9. Allocation failure instead reaches 0x60527c2.
On ordinary returns the +0x89 error store at 0x60529a0 or +0x88 pending
clear at 0x605295f, when reached, precedes 0x6052883. The previous-error
path needs neither store. Failure leads to 0x63f0d70, with no returned
status. The reported fields describe a diagnostic snapshot. Receiver
names and field meanings are inferred from the parent mapping.

## Results and limitations

Of 300 rows per revision, all 40 with canary_ok false are compared across
six fields. Each has a good-canary control with the same pre-check events.
20 baseline discrepancies become zero in the proposed data. The PR leaves
the parent manifest at the old hash. Ten Flush throws bypass the checks.
**Zero of the 40 paths calls SyncInternal** even where a throw is requested.
The next question is whether actual SyncInternal success, failure and
unwind paths preserve different snapshots on both receiver routes.

Calls use supplied outcomes and assume no extra writer mutations. This
does not resolve virtual targets, arbitrary aliasing, allocator behavior,
callee internals, relocations, compiled Rust equivalence or whole ELF
coverage. No gate requested.
