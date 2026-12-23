# RE-001 · #17906 · Replaying the leaf, merge and two redistribution functions

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Input revision `fa97a36c246dfcffeea6a8658f45efb5ebf63674`.

## Evidence

Change types: non-ui
Proof of change: Both lookup verifiers failed their positive replay and both exact-bound suites failed before reaching the binary. Regenerating the archived Intel syntax and exercising the live range helpers restores all four checks.
Test results: 53 tests pass, including byte, digest, manifest, malformed operand and range controls. All 954 regenerated instructions match.
Runtime logs: [offline.log](offline.log) lists the four exact ranges, comparison counts and offline tests. No captured program was executed.
Existing tests emitted ResourceWarning for unclosed fixture reads. The summary keeps the test names and omits temporary paths and warning detail.

GNU objdump defaults to AT&T. The stored instruction at 0x4d24790
is `55 push rbp`, while the original command returns `55 push %rbp`.
The following subtraction at 0x4d2479a reverses operand order too.
The table compares tuples of address, byte tokens, mnemonic and operands.
Both runs use the existing continuation parser. No additional masks apply.

| Exhibit | Range, end excluded | Rows | Address or byte differences | Text differences before | Text differences with -Mintel |
| --- | --- | ---: | ---: | ---: | ---: |
| Leaf | 0x4d24790..0x4d24f68 | 397 | 0 | 351 | 0 |
| Merge | 0x4ca2500..0x4ca2915 | 223 | 0 | 207 | 0 |
| Left | 0x4c93c20..0x4c93f18 | 160 | 0 | 148 | 0 |
| Right | 0x4c9b3b0..0x4c9b6ff | 174 | 0 | 159 | 0 |

The earlier tests extracted a nested `va_bytes` function that no
longer exists. Leaf uses the recorded section mapping directly. Merge
validates that mapping and slices the image through `_va_bytes`.
The tests call those live paths, including bad sizes, the last legal
range and overflow across the upper edge. The leaf test also rejects
a mismatched section delta. Neither packet's disassembly, FDE claims
or bytes changed. No new implementation coverage is claimed.

Reproduce from the repository root with the authenticated artifact.

```bash
for k in leaf_rebalance merge_redistribute; do
    python3 -B -m unittest discover -s tests -p "test_node115_lu_$k*.py" -v
done
```
