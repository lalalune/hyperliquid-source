# RE-005 #3912 · EIP-712 type-hash builders of user-signed actions (40 FDEs)

Target: Linux x86-64 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static analysis only; the
captured binary is never executed.

## Result

All 40 previously unregistered callers of the field-name helper 0x41c5490 (other than the
already registered SendMultiSig builder 0x3bca050) **match relocation-qualified**: 37,952 B,
33,280/33,280 non-relocation bytes equal, 1,168 relocations bound. Both independent builds
produce identical bodies. The 40 windows are newly registered in `research/byte-windows.json`
(`node115-fp-i3912-eip712-type-builder-*`); `python3 tools/byte_window_overlaps.py` reports no overlap (rerun in offline.log). LSDAs and unwind
tables are not compared.

## Observations (from the binary)

- Each builder formats `HyperliquidTransaction:<Name>` through a Rust 1.95 format template
  (`\xc0 <len> <Name>`) with one `&str` argument stored at a `.data.rel.ro` slot that points to
  `HyperliquidTransaction:` (23 B), loads the 16-byte literal `hyperliquidChain` inline, passes
  every other field name through 0x41c5490 (underscore-to-camelCase, see
  [action-signer-entry](../RE-010-node115-action-signer-entry/README.md)), stores 48-byte
  `(String, ParamType)` records and calls the struct-hash constructor through a GOT slot.
- `verify.py` binds every relocation at its #115 site: the template, the prefix argument, the
  chain literal, each key literal (in order, each followed by a call to 0x41c5490), GOT slots
  with `R_X86_64_RELATIVE`, FDE-start callees and the `_Unwind_Resume` PLT entry.
- Field names and Solidity types equal the independent interpreter packet
  [action-wire-typed-data-structs-115](../action-wire-typed-data-structs-115/README.md)
  (`eip712.tsv`) for all 40 builders. GovVote `id` is `bytes32` (ParamType tag 7, payload 0x20).

## Reconstruction ([typed.rs](typed.rs), [driver.rs](driver.rs), [build.sh](build.sh))

One `#[inline(never)] pub fn` per builder calls `ethers_core` `make_type_hash(format!("{}Name",
PREFIX), &[("hyperliquidChain".to_string(), ParamType::String), (key("..."), ...)])`. `typed`
is an rlib (`-Copt-level=3 -Coverflow-checks=yes -Ccodegen-units=8 -Cembed-bitcode=yes`, jemalloc
global allocator, private `key`) linked by a ThinLTO driver, rustc 1.95.0. The driver prints all
40 type hashes; `verify.py --generate` checks that each equals Keccak-256 of the camelCase
EIP-712 type string in both builds.

## Inferences

- Function names (`th_<va>`) and the trait or struct context around each builder are ours; #115
  probably implements `Eip712::type_hash` per action type, as the SendMultiSig packet models.
- The interpreter packet keeps snake_case names in its `encode_type` strings because it models
  0x41c5490 as a plain copy; the camelCase form used for the hashes here follows the proven
  behavior of the helper. The hashes are therefore computed by us, not read from the binary.

## Negative results and controls ([controls.py](controls.py), [offline.log](offline.log))

- `pub fn key` (GOT call instead of a direct call): 0/40. GovVote `id` as `Uint(64)`: 38/40.
  System allocator instead of jemalloc (the `sdallocx` drop shape differs): 0/40.
- A single-crate ThinLTO build (not committed) gave the same instructions but another landing-pad
  order and +2 B per body; the two-stage rlib build above is required.
- Self-test: 40/40 single-byte mutations and 40/40 shifted relocation maps are rejected.

## Reproduce

    P=research/work-items/RE-005-i3912-eip712-type-builders
    bash $P/build.sh work/i3912/eip712-type-builders-build
    python3 $P/verify.py --generate work/i3912/eip712-type-builders-build --self-test
    python3 $P/controls.py work/i3912/eip712-controls
    python3 tests/test_action_wire_i3912_eip712_type_builders_115.py

## Evidence

Change types: non-ui

Proof of change: 40 new relocation-qualified `action-wire` windows (37,952 B). No acceptance gate
changes.
