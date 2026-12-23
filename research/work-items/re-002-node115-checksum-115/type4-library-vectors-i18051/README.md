# RE-002 #18051 — Type-4 library compatibility across the caller boundary

Storage dependency, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `28ec735336ff529355b25bb78505c9b9b6b935cf`, reviewed PR #18052
`3bf9597c2f583688dac9007ccb8cb18a7946d06f`. Offline Python model
comparison with system libxxhash 0.8.2. No captured execution.

## Evidence

The [caller trace](../type4-block-length-i18051/trace.txt) binds ELF VAs
0x6153850 (L+1), 0x6153858 (stored word), 0x616bcf0 (n-1),
0x616bcf7 (helper) and 0x616bcff through 0x616bd0a (unsigned trailer,
32-bit product and XOR). The library receives the original buffer and
explicit L. Both candidate APIs share long code, so the independent
comparison uses libxxhash for every nonempty dispatcher input.

[Offline log](vectors.txt) records source hashes, aggregate counts and
selected boundaries. Four existing seed-zero check values from the sibling
[medium](../../re-002-node115-xxh3-len-129to240-64b-115/check-values.tsv)
and [long](../../re-002-node115-xxh3-hashlong-64b-115/check-values.tsv)
packets are each paired with 00, 01, 80 and ff. Another 309 cases use
the PR pattern (7i+n) modulo 256. Standalone n=0 tests the bypass.
At n=100 the prefix length is 99 and the trailer is 0x19. The expected
word 0x534b1adb stores as db 1a 4b 53. Including the trailer in the helper
or reversing the stored word fails this comparison.

## Reproduce

From the repository root on Linux x86-64 with Python 3.12.3, the base
model and the reviewed commit available locally. Inspect the PR diff before
loading its Python module. The replay pins the exact file hashes. Leave
assertions enabled. Only the scratch copy is written.

```sh
p=research/work-items/re-002-node115-checksum-115/type4-library-vectors-i18051
mkdir -p work/i18051
git show 3bf9597c2f583688dac9007ccb8cb18a7946d06f:tools/checksum115.py > work/i18051/candidate.py
python3 -B "$p/vectors.py" > work/i18051/replay.txt
diff -u "$p/vectors.txt" work/i18051/replay.txt
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Results and limitations

Per API, base 18/326 matched and 308 raised ValueError. Candidate 326/326
matched. The base passes check_packet. The candidate fails the dispatch
table check and changes exactly records.json and result.json among the
four regenerated files. Restoring only the old DISPATCH tuple in memory
passes check_packet, isolating the historical description as the blocker.
No source or historical packet was changed. Keep the old description scoped
to the original case sample when integrating the fix, then rerun both checks.

These are sampled compatibility results. Full native helper equivalence,
Rust implementation, compiled windows and runtime file behavior remain
unmeasured here. No normalization, registration or gate requested.
