# RE-001 #3925 · vaults: the last two uncovered data objects

- Component `vaults` (#3925). Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, read as data and never run.
- Result: two objects, 34 bytes, registered as data windows. With the windows of other packets (most of them from
  [RE-002-i11364-unwind-sweep-vaults-i3925-rebuilt](../RE-002-i11364-unwind-sweep-vaults-i3925-rebuilt/README.md)) every
  RIP-relative reference of the 235 vaults functions into `.rodata`, `.data.rel.ro` and `.data` lies in a registered window.
  The [closing audit](../RE-001-i3925-vaults-closing-audit/README.md) counts them. No gate changes.

| Address | Bytes | Object | Read by |
| --- | ---: | --- | --- |
| `0x7d08e0` | 18 | `enum VaultSpotMode` | `0x292cfd0` |
| `0x647b398` | 16 | `&str` record of `struct Ownership with 2 elements` | `0x402c950` |

[data.py](data.py) compiles [probe.rs](probe.rs) with rustc 1.95.0 and compares both objects without a mask. The pointer word of
the record is zero in both files; the addend of its `R_X86_64_RELATIVE` entry comes from the node and must hold the compiled
text. The length of the string is one that an instruction near its use loads.

The texts were written after reading #115. Equality confirms spelling, extent and layout, not the names in the source.

## Reproduce

```sh
P=research/work-items/RE-001-i3925-vaults-reference-data
python3 -B $P/data.py
python3 -B $P/data.py --probe OUT                                  # rustc 1.95.0
python3 tools/run_tests.py --only tests/test_vaults_reference_data_115.py
```
