# RE-012 #3921 | Nonempty cache to empty table and repeat read

Info API, Linux x86-64 node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base afa1d028a640f615b14660df21505d613bb93ed8. Only this directory changes.
The preceding handoff supplied the compute result and stopped at update
entry. This replay interprets both payloads, the iterator, element drop
and a second length query using the same cache memory.

## Reproduce

Linux x86-64, Python 3.12.3, rustc 1.95.0, repository root.
run.sh replays compute-handoff and uses its two locked offline release
builds of info-api. Only reconstructed Rust executes natively.

```bash
p=research/work-items/RE-012-node115-vault-summaries-cache-read/empty-refresh
bash "$p/run.sh"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Evidence and comparison

offline.log gives ELF VA bounds and FDE hashes (wrapper hashes in
../compute-handoff), then the two-record trace with VA, raw bytes,
operation and successor. State +0xb00 points at a fixture with words
[2^63,0,0,0] at +0x1588. At 0x2a5814a the overflow case falls through.
0x2383006 calls 0x2390bf0, which tests zero at iterator +64.
0x23830a0..0x23830b8 emits [0,8,0]. The ready path carries this
header into 0x2a5c2e0. At 0x2329845 each 120-byte record selects
a name capacity at +32 and pointer at +40. With relationship tag zero,
the deallocator sees these in index order then the old backing allocation
(capacity n+7 times 120), all with lock 8 and the original header.
The replacement and unlock leave [0,0,8,0] including the lock.
After return at 0x2969615 re-enter 0x2969470 with live zero.
The actual length read skips refresh without resetting the cache.

- Change types: non-ui
- Runtime logs: offline.log replace rows give old count, Rust changed,
  new length, second changed, initial state lock and observed free count.
- Test results: 18/18 per build against empty.rs using VaultSummaryCache,
  six lengths times three reader words. The preceding 75/75 also replay.
- Proof of change: five mutations rejected across empty pointer and
  length, drop stride, backing size and destination length offset.

Names and relationships are layout interpretations. Only drop-relevant
fields are populated. Rust compares refresh decisions and length, not
allocator internals. Supply live zero, untracked wrappers, synthetic
clocks and allocator hooks. Model byte-checked XADD locally without
contention. No masks, complete function match, registration or gate.
No concurrency, pending, unwind or response serialization claim.
Next follow a populated compute iterator into replacement and selection.
