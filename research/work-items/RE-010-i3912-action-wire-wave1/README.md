# RE-010-i3912-action-wire-wave1

Clean-room `#![forbid(unsafe_code)]` Rust reconstruction of Node `#115`
(`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`)
`component:action-wire` (`#3912`) `.eh_frame` FDE `0x3d72170..0x3d72352` (`482 B`).

## Target Window

| Window ID | VA Range | Length | Raw-Equal | Relocs | Non-Reloc Diffs |
| --- | --- | ---: | ---: | ---: | ---: |
| `node115-i3912-action-wire-order-status-collect-3d72170` | `0x3d72170..0x3d72352` | `482 B` | `444 / 482 B` (`92.12%`) | `10` | `0` |

## Grounding

- Exact `.eh_frame` FDE: `pc=0000000003d72170..0000000003d72352` (`482 B`).
- Function: `<Vec<OrderStatus> as alloc::vec::spec_from_iter_nested::SpecFromIterNested>::from_iter`
  collecting `Vec<Result<OrderSuccess, L1Error>>` (`112 B`, `align 16`, `Ok` niche `0x1a2`)
  mapped via `convert_order_result(is_frontend: bool, res)` (`#115` `0x420ca80`) into
  `Vec<OrderStatus>` (`48 B`, `align 8`, `Resting`/`Filled`/`WaitingForFill`/`WaitingForTrigger`/`Error(String)`).
- Relocations (`10`, extracted strictly from rebuilt ELF `SHT_RELA` with integer `kind` and `width: 4`):
  - `0x3b` (`GOTPCREL`, `9`): `_rjem_malloc` (`#115` `0x64df480`)
  - `0x111` (`PLT32`, `4`): `convert_order_result` (`#115` `0x420ca80`)
  - `0x15b`, `0x19e`, `0x1c6` (`PLT32`, `4`): `vec::IntoIter<Result<OrderSuccess, L1Error>>::drop` (`#115` `0x3d62d60`)
  - `0x191` (`GOTPCREL`, `9`): `alloc::raw_vec::handle_error` (`#115` `0x64df498`)
  - `0x1a6`, `0x1de` (`GOTPCREL`, `9`): `core::panicking::panic_in_cleanup` (`#115` `0x64df4c0`)
  - `0x1d0` (`PLT32`, `4`): `drop_in_place<Vec<OrderStatus>>` (`#115` `0x3d94b30`)
  - `0x1d8` (`PLT32`, `4`): `_Unwind_Resume` (`#115` `0x63f0a50`)

## Verification

- Compiler profile: `rustc 1.95.0`, `--edition=2021`, `opt-level=3`, `overflow-checks=true`,
  `codegen-units=16`, `lto="thin"`, `-C target-cpu=x86-64`, vendored `tikv-jemallocator =0.6.0`
  (`--offline --locked`, `#![forbid(unsafe_code)]`).
- Deterministic double-build verified across two fresh Cargo target directories.
- Rust unit tests: `4/4` PASS (`layout_matches_node115_grounding`, `empty_input_returns_empty_vec`,
  `maps_ok_variants_and_errors_preserving_order`, `api_flag_false_propagates_to_error_mapping`).
- Negative controls: `3/3` source mutations (`ctl_wrong_in_size_80b`, `ctl_wrong_out_size_32b`,
  `ctl_no_drop_out`) and `4/4` non-relocation single-byte mutations rejected.
