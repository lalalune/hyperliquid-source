# RE-002 #11364 / #3925 · vaults: the last 7 unwind records

- Component `vaults` (#3925); unwind records are tracked across components in #11364.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, read as data and never run.
- Result: the last 7 vaults functions without an `equal` unwind verdict have one. With the earlier ledgers, among them
  [RE-002-i11364-unwind-sweep-vaults-i3925-rebuilt](../RE-002-i11364-unwind-sweep-vaults-i3925-rebuilt/README.md), that is
  235 of the 235 functions of the [vaults inventory](../RE-001-i3925-vaults-function-inventory/README.md). No code window,
  owner or gate changes.

## Method

[build.sh](build.sh) builds five harnesses of other packets. `verify.py --objects` binds the objects after ThinLTO with the
relocation-qualified binding of [RE-002-node115-unwind-comparison](../RE-002-node115-unwind-comparison/README.md), stores each
compiled record in `records.jsonl`, and compares range, CFA program, CIE, personality and exception table with #115. Without a
build, `verify.py` rechecks the stored records against the binary and the registry and runs eight controls.

| Function | Build | Before |
| --- | --- | --- |
| `0x274bfc0` `0x274c270` | subaccount-writers | no verdict |
| `0x3dda220` | snapshot-tail | no verdict |
| `0x44aad40` `0x44acdc0` | batch-1-tail | `padding` |
| `0x44abfb0` | batch-5-tail | `padding` |
| `0x44ae810` | deposit-core-tail | `padding` |

**Padding.** The last FDE of an object is padded to 8 bytes, all others to 4. In their own harnesses the five functions of
the `-tail` builds came last (`0x3dda220` gives `padding` there too). [tail.rs](tail.rs) adds one small function behind them
and changes nothing else. All five records are then equal, so the difference came from the harness layout, not the function.

## Limits

- Records are compared, not their place in the `.eh_frame` section or the order of the exception tables.
- 11 packages of the harness lock files were not in the local cargo cache. They were copied from other machines of this
  project, not downloaded. [crates.txt](crates.txt) lists them with their SHA-256, equal to the lock files.

## Reproduce

```sh
P=research/work-items/RE-002-i11364-unwind-sweep-vaults-closing
python3 -B $P/verify.py
bash $P/build.sh OUT && python3 -B $P/verify.py --objects OUT     # rustc 1.95.0
python3 tools/run_tests.py --only tests/test_unwind_sweep_vaults_closing_115.py
```
