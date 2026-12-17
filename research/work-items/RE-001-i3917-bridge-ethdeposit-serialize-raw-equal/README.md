# RE-001 · Node 115 `bridge` BridgeEthDeposit JSON serializer relocation placements (2 FDEs -> raw-equal)

- **Issue**: 3917 (`bridge`)
- **Target**: Linux x86-64 `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Execution boundary**: static ELF reads and relocation placement only. No captured binary executed. No byte transplantation.
- **Gate status**: upgrades 2 existing bridge windows (`0x290c9f0`, `0x5925a60`; `652 B`; serialize wave2 census records 54 and 180) from relocation-qualified (`583 B` raw-equal) to **2/2 raw-equal**. No new extent. The `identity` gate stays `false`.

## Observations

Both windows are copies of one unlinked body: `SerStructFam38::serialize` (h`1de965e3721068cf`) in the rebuilt wave2 harness (`rustc 1.95.0`, thin LTO). It writes a three-field JSON map (`user`, `usd`, `ethId`). Relocation roles come from the harness object `.rela.text` section:

| Offset | Type | Role (harness symbol) | Rule | Candidates |
| ---: | --- | --- | --- | ---: |
| 62, 100, 141 | PC32 | key strings `user`, `usd`, `ethId` (anon `.rodata`) | **candidate-constrained** over all `.rodata` hits of the key | 472 / 95 / 6 |
| 77, 118, 159 | PLT32 | `SerializeMap::serialize_entry` (two harness instantiations) | **candidate-constrained** over all 135,313 `.eh_frame_hdr` FDE starts | 135,313 |
| 240 | GOTPCREL (`call *`) | `serde_json::error::Error::syntax` | the unique `.got` `R_X86_64_RELATIVE` slot (`0x64e0b08`) whose addend is the registry `Error::syntax` window `0x5c54800` | 1 |
| 280, 316 | PLT32 | `RawVecInner::reserve::do_reserve_and_handle` | **candidate-constrained** over the 49 registry copies | 49 |

Observed destinations: `0x290c9f0` uses keys `0x459fa4`/`0x5fe6de`/`0x5ff466`, entries `0x259da10`/`0x2599a10`/`0x25b1170`, reserve `0x231e050`. `0x5925a60` uses keys `0x459fa4`/`0x937ad5`/`0x937eb4`, entries `0x506d150`/`0x508c8e0`/`0x50860d0`, reserve `0x5963a10`. Both call through the same GOT slot.

## Inferences and limits

- Only the GOT field (2 of 18) follows a rule that does not read the bridge window. The other 16 are candidate-constrained: the candidate set does not come from the window, but the selection uses the target field. They are reported as such.
- The harness uses one `serialize_entry` instantiation (h`38e709cb9b9542a7`) for two keys, while #115 calls three different functions. So the #115 value types differ from the harness (an inference; the types are not recovered here).
- Remaining relocation-qualified bridge windows after this packet: 9 (`BridgeEthIdA` x3, `Bridge2` serializer x2, ABI encoders x4). Unmatched bridge FDEs are not measured here.

## Negative controls

`+8` shift fails 18/18; every alternative candidate fails (813,204); byte-0 flip fails 2/2; zeroing placed fields reproduces the unlinked compiler body 2/2.

## Reproduce

```bash
(cd research/work-items/RE-001-i3917-bridge-ethdeposit-serialize-raw-equal && sha256sum -c MANIFEST.sha256)
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-001-i3917-bridge-ethdeposit-serialize-raw-equal/rebuild.py --check
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v tests/test_bridge_i3917_ethdeposit_serialize_raw_equal_115.py
```

The 49 `do_reserve_and_handle` candidates are frozen in [reserve_candidates.json](reserve_candidates.json) (the registry set when this packet landed). `rebuild.py --check` requires each to still be a registered `do_reserve_and_handle` window, so windows that others register later no longer change the check.
