# RE-009 #3910 checkpoint pivot and small sort

Storage on Linux x86-64 #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 92cb123f50d8438617418cc0174e0dba36304d9d.

## Evidence

Change types: non-ui

Proof of change: The previous ordered-tail comparison stopped at the
dispatch for 21 or more candidates. The count caller at VA 0x38c565a
uses slot 0x64e9268. Its target calls 0x3e3f6f0 at 0x36f2758.
Four calls there share the recursive slot 0x64e9d80 for 0x42edcb0.
That function compares length against 33 at 0x42edccf, routing smaller
inputs to the general small sort via 0x42ee165. The partition path
tests 64 at 0x42edd28 before selecting recursive pivot sampling.
The pivot uses three self calls, then unsigned comparisons of +24 keys.
Small sort reaches the ordering violation message, memcpy and unwind PLT.
See offline.log for exact instructions and caller FDE hashes.

## Reproduce

From the root with locked offline inputs, use an immediate child of work.

```sh
q=research/work-items/RE-009-node115-retention-row-count/large-sort-leaves
bash "$q/build.sh" work/leaf3910 > work/leaf-check.log
cmp "$q/offline.log" work/leaf-check.log
(cd "$q" && sha256sum -c MANIFEST.sha256)
```

Runtime logs: offline.log records two matching rustc builds of the actual
retention source via the skip-fold probe. records.json gives decoded offsets
in compiler.hex. Both dependency bodies are Rust core under the
[sysroot license](../../RE-002-node115-std-census/rust-LICENSE-MIT).
Pivot matches 185/197 raw and small sort 1352/1364 raw. All other bytes
are six four-byte compiler operands with checked destinations. No patched
bytes. Each single-byte low-bit flip and either truncation fails.

Test results: The new debug and release test distinguishes equal-key paths
across all keep positions for 33 inputs around the dispatch, partition and
sampling boundaries, using explicit descending unsigned buckets. These are
synthetic candidate rows before collection, with no target execution.
The standalone quicksort still has 18 non-field differences around its
recursive call. No parent credit or acceptance gate. Next test whether
separate library codegen reproduces the indirect recursion and drift loop.
