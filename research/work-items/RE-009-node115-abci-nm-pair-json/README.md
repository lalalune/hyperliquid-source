RE-009 (issue 3923): pretty-JSON writer of the exchange struct with fields n and m (3 functions, 1,785 B)
=======================================================================================================

Target: Linux x86-64 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual addresses.
Static analysis only. The captured node was not executed.

**Result.** The derived `<NmPair as Serialize>::serialize` of the probe, instantiated for
`&mut serde_json::Serializer<&mut Vec<u8>, PrettyFormatter>`, matches `0x2756610`, `0x420bfb0` and `0x5184750`
(595 B each): every byte outside relocation fields is equal (`check.py`, `offline.log`). Relocation fields are
masked and bound by `harness.py` of `RE-009-node115-abci-config-readers`. Callee addresses come from the node, so
callee identity is not proved here.

Probe (`probe/`): the workspace of `RE-009-node115-abci-multisig-signers-json` (app and sig, sig with 2 codegen
units, serde 1.0.229, serde_json 1.0.154 from `src/node-runtime/vendor`) with a different `sig` library:
`NmPair`, eight company structs that use the same two field types, and the `Vec<u64>` reserve in `sig::write`.

Observations (node 115)
- Field order: `n` (key at `0x5f66ce`, length 1), skipped when its word at +8 is zero, then `m` (key `m`,
  length 1) at +0. Each is written by its own out-of-line `serialize_entry` (`0x2590810`, `0x259bc50`).
- `m` at offset 0 although declared second: rustc moves a field with a niche first, so `m` has a niche
  (`NonZeroU64` in the probe).
- The zero test of `n` reloads the field after the opening brace is stored into the output buffer, so the
  reference to the struct is not `noalias`: the field has interior mutability. `Cell<u64>` reproduces this;
  plain `u64`, `NonZeroU64` and `Option<NonZeroU64>` load the field before the store (589 B bodies).
- Callers: `0x25ae2e0` (map entry writer called by the exchange writer `0x27617e0` for the keys `pmdl`, `pml`,
  `ubgl`, `ubul`) and `0x25988d0`; the copies are reached through `0x4646db0`, `0x4669620`, `0x507f3a0` and
  `0x50921e0`. The part-list labels of these extents (S279, PeriodCounter::record) are neighbour labels.

Inferred, not observed
- `Cell<u64>` and `NonZeroU64` are stand-ins chosen for the observed layout and aliasing; an atomic counter would
  also fit. The field meanings are not recovered.
- This is the node's derived `Serialize` impl, attributed to component `exchange` (its callers are exchange state
  writers); serde_json code is inlined into it.

Reproduce

    python3 research/work-items/RE-009-node115-abci-nm-pair-json/check.py --out SCRATCH
    python3 tools/run_tests.py --only tests/test_abci_config_readers_115.py
