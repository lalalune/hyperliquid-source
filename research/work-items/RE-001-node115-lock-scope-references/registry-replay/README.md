# RE-001 #3906 · Replay the placed lock operands after registry sharding

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `f2247832dbe3f97e6f46c0bc31a23b6eaca135e8`.

The [4,277-operand replay](../README.md) stopped before its first binding.
After `7df1729940`, reading only inline rows missed the 0x29b30c0 anchor
and all 57 placed scopes in `research/byte-windows/fp-foundation.json`.
The test now uses the repository's existing `load_registry` helper.

Reading the full registry also exposed a stale absence assertion. Commit
`536c26091d` registered [new owned candidates](../../RE-001-node115-foundation-lock-owned/README.md)
at the twelve addresses of rejected trials. The test checks those replacements
against their source and target hashes and the target's six-byte flag branch.
It still rejects the earlier trials at offsets 31 and 32. No registry,
captured bytes, comparison masks or coverage totals changed.

[Offline output](offline.log) records both tests before and after, with local
paths shortened. Run from the repository root at the base revision and again
with this correction applied. The extra control replaces each registered
source hash separately in memory with the rejected trial hash.

```sh
PYTHONPATH=tests python3 -B -m unittest -v test_lock_scope_references_115
```
