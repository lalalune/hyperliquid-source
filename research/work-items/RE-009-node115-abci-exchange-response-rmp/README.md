RE-009 #3923 · rmp-serde writers of the action result field res {status, response} (node \x23115)
============================================================================================

Target: artifacts/node/115/hl-node, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Static comparison only; the node binary is never run, the harness is built but never run.

Result
------

Two complete \x23115 .eh_frame FDEs, **1,814 B**, compiled from driver.rs and equal to the target outside relocation
fields (0 non-relocation differences); every relocation destination is decoded and consistent (records.json).
Raw-equal bytes 1,692 / 1,814. Newly registered in research/byte-windows/abci-p01.json.

| start | bytes | serializer | non-relocation equal | raw equal |
| --- | ---: | --- | ---: | ---: |
| 0x59229a0 | 547 | rmp_serde::Serializer<FallibleWriter> (to_vec / to_vec_named) | 475/475 | 475 |
| 0x5922bd0 | 1267 | rmp_serde::Serializer<Vec<u8>> | 1203/1203 | 1217 |

Observations
------------

- Callers: 0x59229a0 only from 0x54835f0 (0x548372c), 0x5922bd0 only from 0x5483230 (0x54832f6, 0x5483369); those
  are the {user, res} writers already registered as node115-abci-nested-response-54835f0 and
  node115-abci-buffered-response-5483230 (RE-001-node115-abci-*-response, independently RE-010-i3924-user-result-rmp-serialize).
- Both write a 2-entry map or array (runtime struct-map flag at serializer +0xb resp. +0x1b), key status with
  ok or err, then key response. Tag byte 0xf selects err and the String at +8 (pointer +0x10, length +0x18);
  every other tag calls the payload writer 0x4d8fcd0 resp. 0x4d8ead0 with the enum address.
- Both return the sret pointer in RAX (mov rax, rbx before ret).

Inferences
----------

- Source: #[derive(Serialize)] #[serde(tag = "status", content = "response", rename_all = "lowercase")]
  enum Response { Ok(Inner), Err(String) }, the res field of the per-user action result. Owner abci: the only
  route found is the ABCI row writer 0x531e200 (RE-001-node115-abci-nested-response, RE-017-abci-result-digest-115).
- Response sits in a different module (codegen unit) from UserResult and from Inner. control.log: with Response in
  the root module next to UserResult both windows stop matching (the writers drop the sret return in RAX).
- Inner is the exchange reply payload, adjacently tagged {type, data}: Order, Cancel, CreateVault, Liquidation,
  TwapOrder, TwapCancel, TrailingStop, CreateSubAccount, Token, Spot, ValidatorVote, GovernanceProposal, SetGlobal,
  Delayed, Default, in the order of the jump table at 0x914e5c (RE-017-abci-res-variants-115). The payload field
  types come from the matched payload writers (RE-001-node115-exchange-reply-writers, -success-data-fields,
  -state-reply-fields, RE-008-node115-rmp-data-h256); they are inferences. The two Response bodies depend only on
  Inner being out of line, its niche (Err takes tag 15) and its 40-byte size.

Unknowns / not matched
----------------------

- The Inner writers 0x4d8fcd0 (2790 B) and 0x4d8ead0 (4600 B) are not matched (ours 2761 B / 4557 B; 13 changed lines
  each in a normalised instruction diff, two causes): (1) #115 keeps two byte-identical data writers for createVault and
  createSubAccount (0x4e0dc50 / 0x4e0ef70, owned 0x4e0f970 / 0x4e0fa80) where our build merges them; (2) #115 calls
  the shared bool field writer 0x4e0f0d0 with the key as an argument (9 call sites in 6 functions), ours
  specialises it with the key folded. The company structs Flags/Flags2/Flags3 in driver.rs did not change (2).
- diagnostic.log (diag.py, diagnostic only, RUSTC_BOOTSTRAP=1, never part of the recipe): with -Zmerge-functions=disabled
  cause (1) disappears (6 changed lines each, all from cause (2)). So #115 did not merge these two identical writers
  although they sit in the same unit and are called from the same function (the owned pair 0x4e0f970 / 0x4e0fa80 is
  likewise byte-identical). Whether #115 was built without MergeFunctions or the two writers differ in
  IR is not established. H160 in a module of its own did not separate them.
- Which variant makes Inner 40 bytes is not established (Delayed, the vectors and the statuses need only 32).

Toolchain
---------

rustc 1.95.0, cargo release profile of harness/Cargo.toml (opt-level 3, overflow checks, thin LTO, default 16
codegen units), CARGO_INCREMENTAL=0, tikv-jemallocator 0.6.0, serde 1.0.229, rmp-serde 1.3.0 / rmp 0.8.15,
impl-serde 0.4.0. harness/Cargo.lock is the RE-010-i3924-user-result-rmp-serialize lock plus impl-serde.

Reproduce
---------

    python3 research/work-items/RE-009-node115-abci-exchange-response-rmp/verify.py              (replay records)
    python3 research/work-items/RE-009-node115-abci-exchange-response-rmp/verify.py --build      (cargo rebuild, must equal bodies.bin)
    python3 research/work-items/RE-009-node115-abci-exchange-response-rmp/verify.py --controls   (module control)
    python3 research/work-items/RE-009-node115-abci-exchange-response-rmp/diag.py              (diagnostic, Inner writers)
    python3 -m unittest tests/test_abci_exchange_response_rmp_115.py

HL_UR_DEPS sets the cargo target directory (default work/user-result-deps). offline.log, control.log and diagnostic.log hold
the commands and outputs behind every number above.
