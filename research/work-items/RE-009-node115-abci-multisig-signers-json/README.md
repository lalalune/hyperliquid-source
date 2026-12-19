RE-009 (issue 3923): pretty-JSON writer of the exchange struct with the field user_to_multi_sig_signers (3 functions, 1,554 B)
==========================================================================================================================

Target: Linux x86-64 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual addresses.
Static analysis only. The captured node was not executed.

**Result.** The derived `<MultiSig as Serialize>::serialize` of the probe, instantiated for
`&mut serde_json::Serializer<&mut Vec<u8>, PrettyFormatter>`, matches `0x27576e0`, `0x3bf2570` and `0x518b110`
(518 B each): every byte outside relocation fields is equal (`check.py`, `offline.log`). Relocation fields are
masked and bound by `harness.py` of `RE-009-node115-abci-config-readers`. Callee addresses come from the node, so
callee identity is not proved here.

Probe (`probe/`): workspace with `app` (binary, tikv-jemallocator 0.6.0) and `sig` (library); rustc 1.95.0,
ThinLTO, 16 codegen units, `sig` with 2 codegen units, serde 1.0.229, serde_json 1.0.154, itoa 1.0.19, memchr 2.8.3
and zmij 1.0.23 from `src/node-runtime/vendor`.

Observations (node 115)
- Body: begin_object (indent plus one with overflow check, opening brace), one call to the shared
  `Compound::serialize_entry` at `0x2593870` with the literal `user_to_multi_sig_signers` (length 0x19), then
  end_object inline (newline, indent copies, closing brace). The entry writer iterates 0x38-byte entries.
- Callers: `0x2ce4830` (`serialize_field` of this struct), called from `0x2c6c800`, the pretty-JSON writer of the
  exchange state (fields `locus`, `perp_dexs`, `spot_books`, `agent_tracker`, and more). The copies `0x3bf2570`
  and `0x518b110` are reached the same way through `0x3d2b420` and `0x5672690`.

Build devices (not claims about the node)
- `serialize_entry::<str, Map56>` stays out of line only when the value is a two-state map (VecDeque or BTreeMap
  iterator, as `L1Map`) and eight structs use it.
- `RawVecInner::reserve::do_reserve_and_handle` keeps its element size and alignment arguments (`ecx = 1`,
  `r8d = 1`) only when the same unit also reserves a `Vec<u64>` (`sig::write`); otherwise the probe calls a
  constant-propagated copy.

Inferred, not observed
- Struct and map names (`MultiSig`, `Map56`, `Row`) are ours; the key and value types of the map are stand-ins
  with the 0x38-byte entry. The field name comes from the node string.
- This is the node's derived `Serialize` impl, attributed to component `exchange` (the struct is a field of the
  exchange state); serde_json code is inlined into it.

Reproduce

    python3 research/work-items/RE-009-node115-abci-multisig-signers-json/check.py --out SCRATCH
    python3 tools/run_tests.py --only tests/test_abci_config_readers_115.py
