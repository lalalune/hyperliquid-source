# RE-005 · #3912 · Compiler output for the Action dispatchers and payloads

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Evidence

- Change types: non-ui
- Test results: [Offline replay and controls](validation.txt) on `c6aea93ba7c9daa7181f60b3b2fa874d5e3b010b` with the changes here. Includes the failed first restoration, inventory checks and focused tests. An unrelated L1 shared-unwind manifest failed on this base.
- Proof of change: [Comparison](comparison.json), [historical registry entries](historical.json) and [replay](verify.py). Of 346 historical entries, 343 now use untouched compiler output, with 270,477 raw-equal bytes of 310,730. Every one of the 268,522 bytes outside the 10,552 recorded relocation fields agrees. Zero full raw matches. Three reused copies are withdrawn.
- Runtime logs: [Static analysis and tests](validation.txt). The captured process was never run. Paths omit the local checkout prefix.

## Why correct the earlier reports?

The [Wave 1 withdrawal](../RE-005-node115-wire-low-wave1-withdrawal/README.md)
identified a problem with treating addresses recovered from the target
as independently linked output. It applies to these six other groups
too. The predicted addresses test relationships among functions and
data in #115. Holding out a function's own bytes still uses the rest of
that ELF. The earlier 45 complete matches after placement in
[the payload experiment](../RE-005-i3912-action-payload-data/README.md)
and all eleven such dispatcher results are **diagnostics only**.

All addresses are ELF virtual addresses. The selected entries came from the six RE-005 packets with active
`placed.hex` sources in this component. The historical file is the exact
list of their registry objects in start order before this change. It
preserves every prior source, label, pointer, mask and target hash.
The earlier tests replay those predictions against this snapshot.
[The live tests](../../../tests/test_action_wire_compiler_windows_115.py)
separately reject a placed source, changed extent, corrupt fixed byte
or reintroduction of an excluded copy.

| Untouched Rust source | FDEs | Bytes | Raw-equal bytes | Relocation fields |
| --- | ---: | ---: | ---: | ---: |
| MessagePack dispatchers | 6 | 63,696 | 52,960 | 2,772 |
| JSON dispatchers retained | 2 | 19,427 | 15,796 | 928 |
| Payloads with call and data predictions | 327 | 223,497 | 198,011 | 6,735 |
| Payloads with call predictions alone | 2 | 966 | 891 | 22 |
| MultiSig and Signature writers | 4 | 1,662 | 1,494 | 48 |
| Outer MultiSig writers | 2 | 1,482 | 1,325 | 47 |

For 341 entries, recover the earlier compiler comparison, including
its complete relocation list. For the two outer MultiSig functions
use the original linked `collection.hex` and `sequence.hex` excerpts
and their emitted fields in [compiler.json](../RE-005-i3912-multisig-outer-writers/compiler.json).
Check the complete FDE, identity, target and source hashes, and that
the historical placement changed bytes only within these fields.
For the retained set the predictions gave 303,894 equal bytes, including
59 whole matches. The correction removes 33,417 bytes of predicted
agreement on those windows.

The independent fee-trial builds at `0x36ab130` still agree on the
unlinked section and 16 compiler fields. The registered comparison is
764/814 bytes, with 750/750 outside the fields. The other 50 bytes
that agreed after address prediction receive no raw-equality credit.

## Exclusions and remaining work

The first restoration exposed three pre-existing negative
[callee comparisons](../RE-005-node115-reuse-callee-audit/README.md).
At `0x2bd0ef0`, `0x4d81e00` and `0x4d89700`, respectively 83, 50 and
86 of 92 calls reach functions whose extents differ from the canonical
copy's callees. Remove all three entries (29,141 bytes) until there is
a separate compiler result with adequate call evidence for each.
None of the 74 lower Wave 1 withdrawals is reversed. The error-description
test now checks the specific historical withdrawal at `0x25f77a0`
when the live entry is absent. A fresh build there stopped at an offline
cache miss for memchr 2.8.2. Its saved comparison remains reproducible.

This review covers the six listed groups. Other packets, the remaining
call and data destinations, original linker layout, exception metadata
and full-component denominator are outside this comparison. Identity
remains open. No compiler inputs or captured artifacts were changed.

## Reproduce

From the repository root with the repository's Python dependencies available.

```sh
p=research/work-items/RE-005-i3912-action-compiler-windows
python3 -B "$p/verify.py"
python3 -B -m unittest -v tests/test_action_wire_compiler_windows_115.py
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
