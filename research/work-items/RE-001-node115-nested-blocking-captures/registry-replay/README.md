# RE-001 #3906 · Recover the seven nested blocking comparisons after sharding

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `2ce66195ccfb663793ff60be7943b60e1c84806c`.

After `7df1729940`, reading only the inline registry rows blocked the
[seven-capture replay](../README.md) before the operand checks. All seven
live entries are in `research/byte-windows/fp-foundation.json`. The test now
uses the existing registry loader to follow the shard list. It still follows
the prior-candidate pointers, checks both caller transfers and reverses the
198 resolved displacements. The layout controls, comparison masks, evidence
and coverage totals are unchanged.

[Offline output](offline.log) shows the original failure and both passing
tests after the reader correction. Checkout prefixes have been stripped.
Run at the repository root before and after applying the test change.

```sh
PYTHONPATH=tests python3 -B -m unittest -v test_nested_blocking_captures_115
```
