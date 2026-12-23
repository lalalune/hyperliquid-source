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

## Reaching the missing call

Follow-up on `5fc50301424accfaafd4b80afd001eeec4d3c4c0`, same target and
toolchain. Run from root with the variables above.

```bash
python3 -B "$p/branches.py" > work/i18080/branches
cmp "$p/branches.log" work/i18080/branches
```

The log compares the digest-checked main model with the static walk, using
three tracer states (absent, disabled, enabled) and six paths each. The
enabled route keeps the wrapper. The others take the load at 0x6052990.
Flush succeeds with null state. The control paths leave SyncInternal
configured to throw so that an unintended call changes the endpoint.
Each row also runs with the canary intact and checks the model's two
writer flags, both call flags and the ordinary or exceptional outcome.
Receiver labels on intact throws are outside this comparison.

| Route per tracer | SyncInternal entered | Final +0x88 | Final +0x89 | Check VA |
|---|---|---|---|---|
| Successful sync | yes | 0 | 0 | 0x6052883 |
| Sync returns code 5 | yes | 1 | 1 | 0x6052883 |
| Sync throws | yes | 1 | 0 | 0x60527e9 |
| Direct I/O | no | 0 | 0 | 0x6052883 |
| Already clear | no | 0 | 0 | 0x6052883 |
| Virtual query throws | no | 1 | 0 | 0x60527e9 |

All 18 paired intact controls agree on the fields tested. The baseline
loses Flush and receiver history in 18/18 bad-canary snapshots and
SyncInternal history in 9/9 reached calls. In particular the cold
endpoint alone cannot distinguish which call threw. Preserve the call
prefix separately from the two writer fields. These are synthetic
callee outcomes, with no PR implementation execution or live fixture
changes. The controller can use these paths to check an integrated
model after repairing the PR manifest. No additional progress gate.
