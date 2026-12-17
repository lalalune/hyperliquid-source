# RE-011-i3922-evm-rpc-relocations-wave2-115

Zero-peeking relocation placement wave (Wave 2) for **37** registered first-party `evm-rpc` (`#3922`) windows strictly disjoint from Wave 1 (`RE-011-i3922-evm-rpc-relocations-wave1-115`) in Node `#115` (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).

## Scope & Zero-Peeking Provenance

- Covers **37** remaining first-party `evm-rpc` windows across lock-scoped RPC handlers, `opt-pair32` drops, async RPC polls, JSON-RPC result deserializers/drops, and identity batches.
- Places **601** relocations strictly zero-peeking from `.dynsym`/`.dynstr`/`.rela.plt`/`.plt`, `.rela.dyn` `R_X86_64_GLOB_DAT` / unique `.got` `R_X86_64_RELATIVE` slots targeting disjoint `foundation` windows, and disjoint `foundation` direct callees (`component == "foundation"`).
- Upgrades all **8** `RE-011-i3922-evm-rpc-result-and-pair-drops-115` `opt-pair32-drop` windows (`8 × 73 B = 584 B`) to **100.00% raw-equal** (`0` remaining relocations).

## Verification

- `python3 -B -O research/work-items/RE-011-i3922-evm-rpc-relocations-wave2-115/rebuild.py --check`
- `python3 -B -O -m unittest tests/test_evm_rpc_i3922_relocations_wave2_115.py`
