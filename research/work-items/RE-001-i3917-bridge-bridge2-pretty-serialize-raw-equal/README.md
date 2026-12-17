# RE-001 · Node 115 `bridge` Bridge2 PrettyFormatter serializer relocation placements (1 FDE -> raw-equal)

- **Issue**: 3917 (`bridge`)
- **Target**: Linux x86-64 `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Execution boundary**: static ELF reads and relocation placement only. No captured binary executed. No byte transplantation.
- **Gate status**: upgrades 1 existing bridge window (`0x44d27a0`, `814 B`, `RE-001-i3917-bridge-abi-and-state-serialize` record 0) from relocation-qualified (`701 B` raw-equal) to **raw-equal**. No new extent. The `identity` gate stays `false`.

## Observations

The unlinked body is `Bridge2Json44d27a0::serialize` h`aa909fc937c4d836` from that packet `harness_state` (`rustc 1.95.0`, thin LTO; body SHA-256 `f820620c...`, one of several `pin_ser` monomorphizations, picked by size and body digest). Its 33 relocation roles come from the harness object `.rela.text`. They have the same kinds as the wave5 Bridge2 serializer `0x291ea40` (`RE-001-i3917-bridge-bridge2-serialize-raw-equal`), with different offsets:

| Role | Type | Rule | Candidates |
| --- | --- | --- | ---: |
| 8 map keys (`eth_id_to_deposit_votes` ... `oaw`) | PC32 | **candidate-constrained** over all `.rodata` hits of the key | 1 to 461 |
| 17 direct callees (`serialize_key`, `K2::serialize`, `serialize_entry` x7, `k3_serialize_field` x7, `k3_end`) | PLT32 | **candidate-constrained** over all `.eh_frame_hdr` FDE starts | 135,313 |
| `do_reserve_and_handle` x2 | PLT32 | **candidate-constrained** over the 49 registry copies | 49 |
| `unreachable!()` message | PC32 | **candidate-constrained** over all `.rodata` hits | 151 |
| two panic `Location`s | PC32 | **candidate-constrained** over the 153 `.data.rel.ro` `serde_json/src/ser.rs` Locations | 153 |
| `Error::syntax`, `core::panicking::panic`, add-overflow panic | GOTPCREL | unique `.got` RELATIVE slot naming the registry window | 1 each |

Observed destinations: keys at `0x7d09dd`, `0x7d09f4`, `0x7d0a0a`, `0x459f80`, `0x7d0a10`, `0x7d0a92`, `0x458380`, `0x7d0a95` (the census anchors), `k3_end` at `0x44f4f10` (also called by BridgeEthIdA `0x44d3100`), Locations `0x6493ad0` / `0x648cff8` (the same pair as BridgeEthIdA `0x44d3100`).

## Inferences and limits

- 3 of 33 fields (the GOT slots) follow rules that do not read the bridge window. The other 30 are candidate-constrained and reported as such.
- Remaining relocation-qualified bridge windows after this packet: 4 ABI encoders (`0x44e6980`, `0x44e6c40`, `0x44e82d0`, `0x44e96a0`). Unmatched bridge FDEs are not measured here.

## Negative controls

`+8` shift fails 33/33; every alternative candidate fails (2,301,358); byte-0 flip fails; zeroing placed fields reproduces the unlinked compiler body.

## Reproduce

```bash
(cd research/work-items/RE-001-i3917-bridge-bridge2-pretty-serialize-raw-equal && sha256sum -c MANIFEST.sha256)
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-001-i3917-bridge-bridge2-pretty-serialize-raw-equal/rebuild.py --check
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v tests/test_bridge_i3917_bridge2_pretty_serialize_raw_equal_115.py
```

The 49 `do_reserve_and_handle` candidates are frozen in [reserve_candidates.json](reserve_candidates.json) (the registry set when this packet landed). `rebuild.py --check` requires each to still be a registered `do_reserve_and_handle` window, so windows that others register later no longer change the check.
