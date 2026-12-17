# RE-001 · Node 115 `bridge` BridgeEthIdA JSON serializer relocation placements (3 FDEs -> raw-equal)

- **Issue**: 3917 (`bridge`)
- **Target**: Linux x86-64 `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Execution boundary**: static ELF reads and relocation placement only. No captured binary executed. No byte transplantation.
- **Gate status**: upgrades 3 existing bridge windows (`0x291f650`, `0x291fcb0`, `0x44d3100`; `1,377 B`; serialize wave3 census records 37, 38, 109) from relocation-qualified (`1,172 B` raw-equal) to **3/3 raw-equal**. No new extent. The `identity` gate stays `false`.

## Observations

Records 37 (`0x291f650`) and 109 (`0x44d3100`) are copies of one unlinked body, wave3 harness `serialize` h`73e77ec897dec133` (20 fields). Record 38 (`0x291fcb0`) is h`46ea81f9c34f419e` (14 fields). Both write a JSON map with one-byte keys `b`, `t`, `e`, `i`, `h`; record 38 also appends `}` through `Vec::extend_from_slice`. Roles come from the rebuilt wave3 harness object `.rela.text` (`rustc 1.95.0`, thin LTO):

| Role | Type | Rule | Candidates |
| --- | --- | --- | ---: |
| one-byte keys `b t e i h }` | PC32 | **candidate-constrained** over all `.rodata` hits of the byte | 18,861 to 94,068 |
| direct callees (`serialize_entry`, `Compound::serialize_key`, `K2::serialize`, `SerializeStruct::end`, `Vec::extend_from_slice`) | PLT32 | **candidate-constrained** over all `.eh_frame_hdr` FDE starts | 135,313 |
| `do_reserve_and_handle` | PLT32 | **candidate-constrained** over the 49 registry copies | 49 |
| `unreachable!()` message | PC32 | **candidate-constrained** over all `.rodata` hits of `internal error: entered unreachable code` | 151 |
| two panic `Location`s | PC32 | **candidate-constrained** over all 153 `.data.rel.ro` Locations whose file string ends in `serde_json/src/ser.rs` | 153 |
| `serde_json::error::Error::syntax` | GOTPCREL | unique `.got` RELATIVE slot `0x64e0b08` naming registry window `0x5c54800` | 1 |
| `core::panicking::panic` | GOTPCREL | unique `.got` RELATIVE slot `0x64df730` naming registry window `0x1680e60` | 1 |
| add-overflow panic | GOTPCREL | unique `.got` RELATIVE slot `0x64df520` naming registry window `0x1681da0` (`overflow_panic::add`) | 1 |

Observed: the `K2::serialize` callee of `0x291f650` is `0x291ee60` and of `0x44d3100` is `0x44d2b50`. Both are bridge Fam34 `BridgeEvent` variant serializers made raw-equal in `RE-001-i3917-bridge-fam34-serialize-raw-equal`. The two Locations are vendored `serde_json/src/ser.rs:664:42` (`Compound::RawValue { .. } => unreachable!()`) and `ser.rs:2022:9` (`self.current_indent += 1`). Read from the target `.data.rel.ro`: `0x6433bb0`/`0x6440c20` for `0x291f650`, `0x6493ad0`/`0x648cff8` for `0x44d3100`.

## Inferences and limits

- 7 of 54 fields (the GOT slots) follow rules that do not read the bridge window. The other 47 are candidate-constrained: the candidate set does not come from the window, but the selection uses the target field. They are reported as such.
- The harness pins serde_json 1.0.140, whose `RawValue` unreachable arm is at `ser.rs:662:42`. #115 has `664:42`, which is the same arm in serde_json 1.0.154 (one extra `Number` arm two lines above). This fits the 1.0.154 vendored copy named elsewhere in the registry. The Location rule reads no line numbers, so it does not depend on this.
- The harness names `panic_const_add_overflow` for the add-overflow GOT call. In #115 the slot names the window labelled `overflow_panic::add`. This label difference is not resolved here.
- Remaining relocation-qualified bridge windows after this packet and the BridgeEthDeposit packet: 6 (`Bridge2` serializer x2, ABI encoders x4). Unmatched bridge FDEs are not measured here.

## Negative controls

`+8` shift fails 54/54; every alternative candidate fails (3,625,375); byte-0 flip fails 3/3; zeroing placed fields reproduces the unlinked compiler body 3/3.

## Reproduce

```bash
(cd research/work-items/RE-001-i3917-bridge-ethida-serialize-raw-equal && sha256sum -c MANIFEST.sha256)
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-001-i3917-bridge-ethida-serialize-raw-equal/rebuild.py --check
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v tests/test_bridge_i3917_ethida_serialize_raw_equal_115.py
```

The 49 `do_reserve_and_handle` candidates are frozen in [reserve_candidates.json](reserve_candidates.json) (the registry set when this packet landed). `rebuild.py --check` requires each to still be a registered `do_reserve_and_handle` window, so windows that others register later no longer change the check.
