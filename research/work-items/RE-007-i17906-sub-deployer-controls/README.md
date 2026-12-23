# RE-007 #17906 · HIP-3 sub-deployer writer controls

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Evidence

Change types: non-ui
Proof of change: A missing seed raised TypeError before the MASK check. The Machine initializer also lacked its inputs, and calling gen_cases without advancing it never ran the NICHE check.
Test results: All 19 tests passed. All six deleted fields raise their own named error. The live reader reproduced all 11 stored exports from the three writer families, 12,036 cases with zero mismatches and 45 of 45 detected negative controls.
Runtime logs: [offline.log](offline.log) records the original failure, comparison summary and files. Static interpretation only.

The initializer reads HEAP_BASE before touching the supplied image or
calling any stubs. That control supplies empty tables, a null image
and an empty coverage set. The generator advances only while the
selected module field is absent. No fixture or verifier was changed.
The underlying packet still records 404 unreached new instructions.

```bash
d=$(mktemp -d)
p=research/work-items/dex-registry-sub-deployers-115
python3 -B -m unittest discover -s tests -p test_dex_registry_sub_deployers_115.py -v
python3 -B tools/dex_registry_sub_deployers_115.py --out "$d"
for f in "$d"/*; do cmp "$f" "$p/${f##*/}"; done
```
