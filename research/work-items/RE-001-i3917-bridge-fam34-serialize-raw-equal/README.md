# RE-001 · Node 115 `bridge` Fam34 (`BridgeEvent` variant) JSON serializer relocation placements (5 FDEs -> raw-equal)

- **Issue**: 3917 (`bridge`)
- **Target**: Linux x86-64 `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Execution boundary**: static ELF reads and relocation placement only. No captured binary executed. No byte transplantation.
- **Gate status**: upgrades 5 existing bridge windows (`0x291ee60`, `0x291f0a0`, `0x44d2b50`, `0x5afbd90`, `0x5afbfd0`; `2,805 B`; serialize census records 27, 28, 99, 156, 157) from relocation-qualified (`2,506 B` raw-equal) to **5/5 raw-equal**. No new extent. The `identity` gate stays `false`.

## Observations

The serializer writes one of six unit-variant names (`Deposit`, `InvalidatedWithdrawal`, `RequestedWithdrawal`, `FinalizedWithdrawal`, `FinalizedValidatorSetUpdate`, `RequestedValidatorSetUpdateEvent`) as a JSON string through a 6-way jump table. Relocation roles come from the rebuilt serialize-census harness object (`rustc 1.95.0`, `serde_json 1.0.154`, symbol h`281a3816b6c45bc5`):

| Offset | Type | Role | Rule | Candidates |
| ---: | --- | --- | --- | ---: |
| 7 | PC32 | jump table | blind `.rodata` scan: the unique 4-aligned table whose 6 entries resolve to the case offsets from the harness `.rela.rodata` (addends `0x14 0xd5 0x7c 0xb0 0x54 0x112` minus 4k) | 1 per window |
| 54, 102, 150, 198, 243 | PC32 | five variant names | the harness emits them as one block in anon order (`Deposit` ... `FinalizedValidatorSetUpdate`); the concatenation occurs exactly 3 times in `.rodata`; take the block nearest above the window jump table | 3 |
| 288 | PC32 | `RequestedValidatorSetUpdateEvent` (`.rodata.cst32`) | unique 32-byte hit (`0x4584c0`) | 1 |
| 301 | PLT32 | `serde_json::ser::format_escaped_str_contents` | **candidate-constrained** over the 6 registry copies | 6 |
| 353 ... 548 (x7) | PLT32 | `RawVecInner::reserve::do_reserve_and_handle` | **candidate-constrained** over the 49 registry copies | 49 |

Observed layout: one jump table per window (`0x5fd4f8`, `0x5fd510`, `0x7cfb70`, `0x93d290`, `0x93d2a8`); name blocks `0x5fe8fe` (two windows), `0x7d0b30`, `0x93e5bb` (two windows).

## Inferences and limits

- 35 of 75 fields follow rules that do not read the bridge window. The 40 callee fields (8 per window) are chosen by candidate-constrained matching: the candidate set comes from registry labels, but the selection uses the target field. They are reported as such. The chosen callee is not always the nearest copy (`0x44d2b50` calls `0x46708b0` above itself), so no proximity rule is claimed.
- Remaining relocation-qualified bridge windows after this packet and the `visit_seq` packet: 11 (`BridgeEthDeposit` x2, `BridgeEthIdA` x3, `Bridge2` serializer x2, ABI encoders x4). Unmatched bridge FDEs are not measured here.

## Negative controls

`+8` shift fails 75/75; every alternative candidate fails (1,755); byte-0 flip fails 5/5; zeroing placed fields reproduces the unlinked compiler body 5/5.

## Reproduce

```bash
(cd research/work-items/RE-001-i3917-bridge-fam34-serialize-raw-equal && sha256sum -c MANIFEST.sha256)
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-001-i3917-bridge-fam34-serialize-raw-equal/rebuild.py --check
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v tests/test_bridge_i3917_fam34_serialize_raw_equal_115.py
```

The 49 `do_reserve_and_handle` candidates are frozen in [reserve_candidates.json](reserve_candidates.json) (the registry set when this packet landed). `rebuild.py --check` requires each to still be a registered `do_reserve_and_handle` window, so windows that others register later no longer change the check.
