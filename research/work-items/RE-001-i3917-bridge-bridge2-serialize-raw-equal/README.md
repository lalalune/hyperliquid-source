# RE-001 · Node 115 `bridge` Bridge2 JSON serializer relocation placements (1 FDE -> raw-equal)

- **Issue**: 3917 (`bridge`)
- **Target**: Linux x86-64 `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Execution boundary**: static ELF reads and relocation placement only. No captured binary executed. No byte transplantation.
- **Gate status**: upgrades 1 existing bridge window (`0x291ea40`, `922 B`, serialize wave5 census record 7) from relocation-qualified (`790 B` raw-equal) to **raw-equal**. No new extent. The `identity` gate stays `false`.

## Observations

The window is wave5 harness `serialize` h`af9ad4544d9be1d9` (`rustc 1.95.0`, thin LTO). It writes the Bridge2 state map with keys `eth_id_to_deposit_votes`, `finished_deposits_data`, `dvp`, `dvpd`, `lfd`, `bal`, `last_pruned_deposit_block_number`, `oaw` (from the harness `.rodata`/`.rodata.cst4`/`.rodata.cst32` anon sections). Relocation roles come from the harness object `.rela.text`:

| Role | Type | Rule | Candidates |
| --- | --- | --- | ---: |
| 8 map keys | PC32 | **candidate-constrained** over all `.rodata` hits of the key | 1 to 461 |
| 18 direct callees (`Compound::serialize_key` x2, `K2::serialize` x2, `serialize_entry` x6, `k3_serialize_field` x7, `k3_end`) | PLT32 | **candidate-constrained** over all `.eh_frame_hdr` FDE starts | 135,313 |
| `do_reserve_and_handle` x3 | PLT32 | **candidate-constrained** over the 49 registry copies | 49 |
| `unreachable!()` message | PC32 | **candidate-constrained** over all `.rodata` hits | 151 |
| two panic `Location`s | PC32 | **candidate-constrained** over the 153 `.data.rel.ro` Locations whose file ends in `serde_json/src/ser.rs` | 153 |
| `Error::syntax`, `core::panicking::panic`, add-overflow panic | GOTPCREL | unique `.got` RELATIVE slot (`0x64e0b08`, `0x64df730`, `0x64df520`) naming the registry window | 1 each |

Observed: the harness calls one `k3_serialize_field` seven times, but #115 calls seven different functions (`0x293b5a0`, `0x293b660`, `0x293b240`, `0x293af20`, `0x293bb30`, `0x293af60`, `0x293b8d0`). `k3_end` resolves to `0x293bcc0`, the `SerializeStruct::end` callee also used by BridgeEthIdA. The Locations are the same `ser.rs:664:42` / `ser.rs:2022:9` pair (`0x6433bb0`, `0x6440c20`) as in `RE-001-i3917-bridge-ethida-serialize-raw-equal`.

## Inferences and limits

- 3 of 35 fields (the GOT slots) follow rules that do not read the bridge window. The other 32 are candidate-constrained and reported as such.
- The distinct #115 field-serializer callees mean the #115 field types differ from the harness single `K3` type. They are not recovered here.
- Remaining relocation-qualified bridge windows after the BridgeEthDeposit, BridgeEthIdA and this packet: 5 (`Bridge2` PrettyFormatter serializer `0x44d27a0`, ABI encoders x4). Unmatched bridge FDEs are not measured here.

## Negative controls

`+8` shift fails 35/35; every alternative candidate fails (2,436,718); byte-0 flip fails; zeroing placed fields reproduces the unlinked compiler body.

## Reproduce

```bash
(cd research/work-items/RE-001-i3917-bridge-bridge2-serialize-raw-equal && sha256sum -c MANIFEST.sha256)
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-001-i3917-bridge-bridge2-serialize-raw-equal/rebuild.py --check
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v tests/test_bridge_i3917_bridge2_serialize_raw_equal_115.py
```

The 49 `do_reserve_and_handle` candidates are frozen in [reserve_candidates.json](reserve_candidates.json) (the registry set when this packet landed). `rebuild.py --check` requires each to still be a registered `do_reserve_and_handle` window, so windows that others register later no longer change the check.
