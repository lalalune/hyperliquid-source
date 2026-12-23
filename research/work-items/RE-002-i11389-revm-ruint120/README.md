# RE-002 #11389: revm-interpreter 41.0.0 `Interpreter::halt` and `control::return_inner` of node #115, rebuilt with ruint 1.20.0

- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Attribution: dependency-tagged (component `evm` as in the wave-18 revm packet, dependency `vendored-crates:revm-interpreter`),
  not first-party credit. Unmodified crates.io sources.
- Result: three new node115 windows, each a complete `.eh_frame` FDE and relocation-qualified:

| FDE | bytes | raw-equal | compiled symbol |
| --- | ---: | ---: | --- |
| `0x432cd90..0x432cf66` | 470 | 447 | `revm_interpreter::interpreter::Interpreter<IW>::halt` |
| `0x43354c0..0x43358e2` | 1058 | 987 | `revm_interpreter::instructions::control::return_inner` |
| `0x546bd10..0x546c132` | 1058 | 989 | same body as the row above |

  2,586 bytes, 2,423 raw-equal, 2 compiled bodies. The two `return_inner` windows use one compiled body. In node #115 three
  of its relocation symbols resolve to a different address in each copy (the `Box<...>` drop glue and two anonymous
  constants), as with one copy per codegen unit. Relocation values come from the compiler relocation records, not from
  node #115.

## Harness

`harness/` is the `RE-002-node115-revm-alloy-wave18-census` harness (revm 41.0.0, ThinLTO, rustc 1.95.0, jemalloc) with
three changes: `codegen-units = 2`, `ruint = "=1.20.0"` in `lib_revm/Cargo.toml`, and a lockfile with ruint 1.20.0,
bytes 1.11.1 and smallvec 1.13.2. ruint 1.20.0 is the only cached release that fits all 32 `z_vendor/ruint` panic
locations of node #115 (`RE-002-i11389-alloy-trie-retainer/ruint_fit.py`, output in `offline.log`). bytes 1.11.1 and
smallvec 1.13.2 are the releases `RE-002-node115-data-objects/versions.tsv` names.

Controls in `offline.log`: the unchanged wave-18 lock at 2 units, and this harness at 16 units, give no body of the
target lengths.

## Reproduce

```sh
sh build.sh A; sh build.sh B
python3 -B census.py --generate A/x86_64-unknown-linux-gnu/release/deps B/x86_64-unknown-linux-gnu/release/deps
python3 -B census.py --rebuild B/x86_64-unknown-linux-gnu/release/deps
python3 -B census.py
python3 -m unittest tests.test_dep_revm_ruint120_115
```

## Observations, inferences, unknowns

- Observed: FDE extents, raw-equal counts, every byte outside the relocation fields equal, relocation targets consistent
  within each window, the controls.
- Inferred: node #115 builds revm with ruint 1.20.0, and these functions sit in a 2-unit-like partition.
- Not closed (diagnostic at the end of `offline.log`): STATICCALL 0x4336fd0 (836 B) now has an 836-byte body that is not
  relocation-qualified (a register-order difference in the inlined drop of the previous frame action); TSTORE 0x4331640
  (150 B) has a 150-byte body that is not qualified (node passes the journal at host+0x270, the harness host type puts it
  elsewhere, so the node host type is needed).
