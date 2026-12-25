# RE-002 #11364, RE-004 #3913: unwind records of three fees functions

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses. MIT. The node is read as data;
neither it nor a rebuilt program is run or linked. rustc 1.95.0.

Three registered fees functions had an equal rebuilt body, but no unwind record had been compared
(`RE-004-node115-fees-independent-review`). This packet rebuilds the harness that each merged packet names and compares
the record of the equal function: code range, call frame program, CIE, personality routine and exception table (LSDA)
with its type entries.

| function | harness | record |
| --- | --- | --- |
| `0x3ebfdb0` rayon `bridge_producer_consumer::helper` | `RE-004-node115-agy-fees-solvency-rayon-helper` | equal |
| `0x413c740` `collect_seq` of the extra destination fractions | `RE-004-node115-agy-fees-extra-dest-fractions-413c740` | equal |
| `0x5b49e20` `Clone` of the fee state of one user | `RE-010-i11390-state-part-clones` | equal |

`records.json` holds the compiled records in full, so `packet.py` compares them with the node without a build.
`tools/unwind_registry.py` imports `results.tsv`. No window or owner is changed.

## Reproduce

```sh
p=research/work-items/RE-002-i11364-unwind-sweep-fees-i3913-rebuilt
python3 -B $p/packet.py
python3 -B $p/packet.py --rebuild "$(mktemp -d)"
python3 -m unittest tests.test_unwind_sweep_fees_i3913_rebuilt_115
```

[offline.log](offline.log) is the output of the second command on macOS (cross build, objects only). The controls change
the range, the personality, the types and one bit of every byte of the stored CIE, call frame program and exception
table, and swap records between functions.

## Limits

- Link-time pointers are compared by what they name: the personality by symbol (`0x5cad7b0` is registered as equal to
  the rustc one), the exception table by content.
- The rayon harness is built without `-Cllvm-args=-threads=4`. Its packet names that flag; this rustc rejects it as
  unknown. The body is equal without it.
- An equal record does not prove that the node's source has the same types or names.
