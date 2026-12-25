# RE-008 Node #115: Consensus Audited Relocation-Field Placement (589 Windows)

Target: Linux x86-64 `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Scope
Promotes all `589` remaining first-party relocation-qualified `consensus` windows (`340,710` bytes) to raw-equal using audited relocation-field placement, following `RE-005-node115-serialization-relocation-fields`, `RE-009-node115-agy-storage-relocation-fields`, and `RE-011-node115-agy-evmrpc-relocation-fields`.

- Every window starts from its already-registered clean-room rebuilt body (`pre_promotion.json`) with `0` non-relocation byte differences against Node #115.
- All `7,197` 4-byte ELF x86-64 relocation fields (including `10` exact x86-64 ELF TLS psABI 4.2.5 `gottpoff-ie-le` 3-byte opcode relaxations) are independently validated for width, kind, instruction operand encoding, and valid `#115` destination before filling from `#115`.
- Every promoted window preserves its exact pre-promotion entry under `"prior_candidate"`.
- Unqualified window `0x25fbb90` (`consensus-mempool-event-reports.json`) and open `consensus` FDEs remain open; `consensus.gates.identity` remains `false`.

## Verification
```sh
python3 -B research/work-items/RE-008-node115-agy-consensus-relocation-fields/verify.py --self-test
(cd research/work-items/RE-008-node115-agy-consensus-relocation-fields && sha256sum -c MANIFEST.sha256)
```
