RE-002 #11389: revm 41.0.0 host::log, return_inner, discard_tx and Bytecode::new_eip7702 of node #115 (alloy-primitives `rand`, per-function unit counts)
===

- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Attribution: dependency-tagged (component `evm`, dependencies `vendored-crates:revm-interpreter`, `revm-context`,
  `revm-bytecode`), not first-party credit. Unmodified crates.io sources.
- Result: 9 node115 windows, each a complete `.eh_frame` FDE and relocation-qualified: 8,146 bytes, 7,521 raw-equal,
  7 compiled bodies. Each body is identical in two fresh builds with the same unit count (`offline.log`).

| FDE start | bytes | raw-equal | function | units |
| --- | ---: | ---: | --- | ---: |
| `0x29929d0` | 1314 | 1231 | `instructions::host::log` | 2 |
| `0x2992f00` | 1093 | 1010 | `instructions::host::log` | 2 |
| `0x2993350` | 975 | 900 | `instructions::host::log` | 2 |
| `0x2993720` | 1200 | 1117 | `instructions::host::log` | 2 |
| `0x29990c0` | 1057 | 986 | `instructions::control::return_inner` | 2 (1 gives the same body) |
| `0x2970360` | 1004 | 958 | `JournalInner::discard_tx` | 1 |
| `0x2977710`, `0x4325e80`, `0x5469110` | 501 each | 438, 439, 442 | `Bytecode::new_eip7702` | 4 |

The four `log` bodies are four instances of the const-generic handler (inferred: different topic counts); the window labels
keep the generic name. Relocation values come from the compiler relocation records, not from node #115.

Harness and builds
---

The harness is `../RE-002-i11389-revm-rand/harness` (revm 41.0.0, ruint 1.20.0, alloy-primitives feature `rand`;
see that README). `build.sh N OUT` builds it with `CARGO_PROFILE_RELEASE_CODEGEN_UNITS=N`. Each target is compared
with the build whose unit count `UNITS` in `census.py` names: no single unit count gives all nine, as the surveys in
`offline.log` show. Cargo puts the profile into `-C metadata`, so the same function has a different symbol hash per
unit count; `census.py` compares relocation names across windows without that hash.

Controls in `offline.log`: the same harness at 3 units (control 1) and the harness without `rand` (control 2)
qualify none of the nine.

Reproduce
---

```sh
for n in 1 2 4; do sh build.sh $n U${n}A; sh build.sh $n U${n}B; done
D=x86_64-unknown-linux-gnu/release/deps
python3 -B census.py --generate 1=U1A/$D 1=U1B/$D 2=U2A/$D 2=U2B/$D 4=U4A/$D 4=U4B/$D
python3 -B census.py --rebuild 2=U2B/$D
python3 -B census.py
python3 -m unittest tests.test_dep_revm_rand_units_115
```

Observations, inferences, unknowns
---

- Observed: FDE extents, raw-equal counts, every byte outside the relocation fields equal, relocation targets
  consistent, the controls.
- Inferred: these handlers sit in partitions that the harness only reproduces at the listed unit counts; the real
  node partition is not reproduced by one harness build.
- Unknown: which `log` topic count each window is (not needed for the comparison).
