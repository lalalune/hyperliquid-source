RE-009 (issue 3923): pretty-JSON writer of DelayedAction, the element of DelayedActionTracker (3 functions, 2,136 B)
===================================================================================================================

Target: Linux x86-64 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual addresses.
Static analysis only. The captured node was not executed.

**Result.** The probe `<DelayedAction as Serialize>::serialize`, instantiated for
`&mut serde_json::Serializer<&mut Vec<u8>, PrettyFormatter>`, matches `0x2755630`, `0x3beee80` and `0x4d75560`
(712 B each): 620 of 620 bytes outside relocation fields are equal in each (`check.py`, `offline.log`).
Relocation fields are masked and bound by `harness.py` of `RE-009-node115-abci-config-readers`. Callee addresses
come from the node, so callee identity is not proved here.

Probe (`probe/`): workspace with `app` (binary, tikv-jemallocator 0.6.0) and `sig` (library); rustc 1.95.0,
ThinLTO, 166 codegen units, `sig` with 8 codegen units, serde 1.0.229, serde_json 1.0.154 (`raw_value`,
`unbounded_depth`), impl-serde 0.4.0, itoa 1.0.19, memchr 2.8.3 and zmij 1.0.23 from `src/node-runtime/vendor`.

Observations (node 115)
- Field order from the literals and calls: `user` (map key `0x26077c0`, then impl-serde `serialize_raw`
  `0x2630fd0`, a 20-byte value), `action` (key, then `0x2bc95f0`, registered as Serialize for Action), `id`
  (key, then `0x2756230`, registered as HeightTxIndex serialize), `is_frontend` (shared
  `serialize_entry` `0x25a2440`), `expires_after` (`serialize_field` `0x282cd90`), `broadcaster`
  (`serialize_field` `0x282d480`), then `SerializeStruct::end` `0x282d950`.
- Callers: `0x2755630` is called once, from the collect_seq writer `0x2582b80`, which is reached from
  `0x2596650` called by `0x2755010` (registered as DelayedActionTracker serialize, component action-wire). The
  copies are reached the same way from `0x4635300` and `0x50211f0`.

Build devices (not claims about the node)
- `serialize_key` stays out of line (520 B, as `0x26077c0`) only with extra map-key users and a `collect_str`
  user in the same crate (`sig::extra`); without them it is inlined into `serialize_entry`, which then stays out
  of line (exploratory builds, not logged here).
- `Action` and `HeightTxIndex` serialize without `#[inline(never)]`: with it rustc gives them external linkage
  and the probe calls them through the GOT. A fallible `Action` body keeps the `test rax, rax` after the call.
- `sig::other::Other`, the `Vec<u64>` and `Vec<[u32; 3]>` reserves and `write_all` are company code from the
  earlier multisig recipe; they were not minimised.

Inferred, not observed
- `Action`, `HeightTxIndex`, `Broadcaster` bodies and the field layout are stand-ins; only their call sites are
  compared. Field names come from the node literals the function loads (`0x459fa4`, `0x5f6ea7`, `0x5f635f`, `0x5f6ead`, and the keys passed to the two `serialize_field` calls).
- Registered as component action-wire, the owner of the parent DelayedActionTracker writer. The owner table lists
  these functions under crate:serde_json because of inlined serde_json panic locations; the code is the derived
  Serialize impl of a first-party type.

Reproduce

    python3 research/work-items/RE-009-node115-abci-delayed-action-json/check.py --out SCRATCH
    python3 tools/run_tests.py --only tests/test_abci_config_readers_115.py
