RE-009 (issue 3923): rmp_serde write_named for the tuple (Address, CreateVaultAction) (1 function, 574 B)
========================================================================================================

Target: Linux x86-64 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual addresses.
Static analysis only. The captured node was not executed.

**Result.** One compiled `rmp_serde::encode::write_named` body (rmp-serde 1.3.0, rustc 1.95.0, ThinLTO, 16 codegen
units, `-Cllvm-args=--import-instr-limit=65`) matches node function `0x41d4c70`: 534 of 534 bytes outside relocation
fields are equal, 535 of 574 raw-equal (`check.py`, `offline.log`). The census over every node FDE of that size
returns only `0x41d4c70`. Relocation fields are masked and bound by `harness.py` of
`RE-009-node115-abci-config-readers`. Callee addresses come from the node; each named callee is a registered window:
`0x41d3a50` (Tuple::serialize_element for the Address element), `0x46c9450` (CreateVaultAction Serialize,
`RE-010-i3912-direct-action-serializers`), `0x41d3f60` (Tuple::end).

Observations (node 115)
- `0x41d4c70(out, buf, tuple)` (result pointer, Vec writer, tuple pointer) writes `write_array_len(2)`, then element 0
  at `tuple+0` through `0x41d3a50`, then (if the byte buffer of rmp-serde's `Tuple` is still live) flushes it with
  `write_array_len` and `write_uint` per byte, then element 1 at `tuple+0x18` through `0x46c9450` directly on the
  serializer, then `Tuple::end` `0x41d3f60`. Address (20 bytes) at `+0` and the action at `+0x18` is the rustc layout
  of `(Address, CreateVaultAction)`; the probe reproduces it.
- Sole caller `0x38d2ef0` builds an empty `Vec`, calls `0x41d4c70`, unwraps (`0x8000000000000004` is Ok) and hashes
  the bytes (Keccak-256, as its sibling `0x38d3100` in `RE-005-node115-event-context-id`).
- Owner: `component:l1-shared` in `RE-001-node115-function-owners/owners.tsv.gz` (callers-first-party). The code is
  rmp-serde's generic, so the window carries `dependency: vendored-crates`.

Build devices (not claims about the node)
- `probe/` is the harness of `RE-010-i3912-direct-action-serializers` (renamed `app`) plus an out-of-line generic
  `enc` (`to_vec_named(x).unwrap()`) for five tuples. The extra tuples give the Address `serialize_element` more
  callers so it stays out of line, as in the node (`0x41d4870` calls it twice).
- `(Address, SubAccountModifyAction)` compiles to a second 574 B body with the same bytes outside relocations; it binds
  a different action serializer and is not claimed.
- Negative control (`offline.log`): without `--import-instr-limit=65` the writer is 584 B; the only difference is the
  unwind cleanup test of the buffered `Vec` (`cap*2 == 0` instead of the node `cap <= 0`).

Inferred, not observed
- That the tuple is the input of the vault address derivation for CreateVault is inferred from the callee types and
  the Keccak caller; the call sites above `0x38d2ef0` were not traced.

Reproduce

    python3 research/work-items/RE-009-node115-l1-create-vault-tuple-writer/check.py --out SCRATCH
    python3 tools/run_tests.py --only tests/test_abci_config_readers_115.py
