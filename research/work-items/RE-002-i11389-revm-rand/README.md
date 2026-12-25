RE-002 #11389: revm 41.0.0 journal and host helpers of node #115, rebuilt with alloy-primitives feature `rand`
===

- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Attribution: dependency-tagged (component `evm`, dependencies `vendored-crates:revm-interpreter`, `revm-context`,
  `revm-context-interface`, `alloy-trie`), not first-party credit. Unmodified crates.io sources.
- Result: 13 node115 windows, each a complete `.eh_frame` FDE and relocation-qualified: 13,089 bytes, 12,408 raw-equal,
  8 compiled bodies, identical in two fresh builds (`offline.log`).

| FDE start | bytes | raw-equal | function |
| --- | ---: | ---: | --- |
| `0x4335cf0`, `0x4336560` | 2160 each | 2033 each | `instructions::contract::call_helpers::load_acc_and_calc_gas` |
| `0x546c330` | 2160 | 2034 | same body |
| `0x2990fe0`, `0x432edd0`, `0x432ef50` | 374 each | 360 each | `instructions::host::load_account` |
| `0x2994490`, `0x2994990` | 1271 each | 1251 each | `instructions::host::sstore` |
| `0x29926f0` | 728 | 665 | `instructions::host::log` |
| `0x29998f0` | 525 | 509 | `call_helpers::get_memory_input_and_out_ranges` |
| `0x2972200` | 398 | 370 | `JournalInner::eip7708_emit_burn_remaining_balance_logs` |
| `0x4356b80` | 797 | 721 | `drop_in_place::<revm_context_interface::result::ExecutionResult>` |
| `0x4357cf0` | 497 | 461 | `drop_in_place::<Option<alloy_trie::proof::retainer::ProofRetainer>>` |

Copies share one compiled body each; relocation symbols that resolve to a different address per copy are counted by
`census.py` (10 of 45), as for differing-callee copies. Relocation values come from the compiler relocation records,
not from node #115. Two more qualified bodies of this build, the drop glue of the harness `Context` and `Evm` types,
are not registered: their generic arguments name harness types (`CacheDB`, `EmptyDB`) and the node types are not known.

Harness
---

`harness/` is the version-3 harness of `RE-002-i11389-revm-ruint120` (revm 41.0.0 with features
`optional_block_gas_limit`, `optional_eip3607`, `optional_no_base_fee`, ruint 1.20.0, bytes 1.11.1, smallvec 1.13.2,
ThinLTO, rustc 1.95.0, jemalloc, one context with `&mut CacheDB<EmptyDB>`) with two changes:

- alloy-primitives feature `rand`. With `std` and `rand`, alloy-primitives makes its `FbBuildHasher` maps use
  rustc-hash `FxRandomState`, a hasher with a per-map seed, instead of the zero-size `FxBuildHasher`. That makes every
  such map in revm-state `Account` and in `JournalInner` larger. In the disassembly of `load_acc_and_calc_gas` the
  node reads the loaded account and the host fields after the journal at larger offsets than the harness without
  `rand`, and node `JournalInner::tstore` (0x4324490, not registered) mixes a thread-local seed into its hash; with
  `rand` the offsets of the build agree with the node.
- `codegen-units = 3`.

Controls in `offline.log`: the harness without `rand` (control 1) qualifies none of the 13; the harness with `rand` at
2 units (control 2) qualifies 8 of them but not `load_acc_and_calc_gas`, the two drop glues and the eip7708 helper.
Control 3 surveys the 14 targets of `RE-002-i11389-revm-ruint120` in build A of this harness: none qualifies.

Reproduce
---

```sh
sh build.sh A; sh build.sh B
python3 -B census.py --generate A/x86_64-unknown-linux-gnu/release/deps B/x86_64-unknown-linux-gnu/release/deps
python3 -B census.py --rebuild B/x86_64-unknown-linux-gnu/release/deps
python3 -B census.py
python3 -m unittest tests.test_dep_revm_rand_115
```

Observations, inferences, unknowns
---

- Observed: FDE extents, raw-equal counts, every byte outside the relocation fields equal, relocation targets
  consistent within each window, the two controls.
- Inferred: the node builds alloy-primitives with `rand` (seeded Fx maps). The windows of `RE-002-i11389-revm-ruint120`
  were matched without it and stay valid byte comparisons; at 3 units with `rand` this harness does not reproduce
  them, so the two packets use different partitions of the same sources. One harness that reproduces both sets is
  not found yet.
- Unknown: the node database and context types; `JournalInner::tstore` 0x4324490 (948 B) is not matched.
