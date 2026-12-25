# RE-012 #3921 | Populated vault table iteration

Info API, Linux x86-64 node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source and reference base 95ed12a1d665d588fdd524a3aa22257a76cb5081.
Only this packet changes. Previously empty-refresh exercised zero remaining.
Here the offline interpreter follows the iterator from entry through return
for all 1,118 records and 14 exhausted calls.

## Reproduce

From repository root on Linux x86-64, Python 3.12.3, rustc 1.95.0
(59807616e), default linker, two optimized standalone std builds.
Only independent Rust runs natively. No Cargo dependencies.

```bash
p=research/work-items/RE-012-node115-vault-summaries-cache-read/populated-tree
bash "$p/run.sh"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Observations

offline.log records exact ELF FDE bounds and hashes, direct call bytes
at 0x2383006 and 0x2383385 in the compute collector, and the first
occurrence of each traversed edge for height two with two root keys.
0x2390bf1 reads remaining at +64. Nonzero decrements before traversal.
For tag one with null cursor, +16 and +24 supply the root and height.
The descent loads edge zero at +0x8d0. Exhausting a node ascends via
+0 and edge index +0x8cc, comparing against parent count +0x8ce.
An internal item advances the cursor down its right subtree while
returning the internal pair itself. At 0x2390db1 the two return pointers
are node + 2032 + 20*i and node + 8 + 184*i. Exhaustion leaves the
cursor unchanged and returns RAX zero. RDX is ignored on exhaustion.

## Comparison and limits

- Change types: non-ui
- Runtime logs: offline.log tree rows give height, root count, pair count
  and SHA-256 of ordered 20-byte key plus first eight value bytes per item.
- Test results: 7/7 trees per build. Compare every pointer, remaining
  count and ordered payload against reverse-inserted Rust BTreeMap output.
- Proof of change: four altered immediates for value stride, key base,
  leaf increment and right descent produce wrong pointer pairs.

B-tree terminology is inferred. Synthetic nodes, no production allocation
or tree construction claim. No masks, helper calls on the tested paths,
panic handling, height-eight unrolling, compiled identity, registration
or gate claimed. Next connect the two calls through actual summary
construction and cache publication.
