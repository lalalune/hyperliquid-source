# RE-005-node115-serialization-relocations-raw-equal

Independent zero-peeking relocation placement closing **100% (56 / 56)** of all remaining
non-raw-equal `serialization` windows in `research/byte-windows.json` for Linux x86-64
Node `#115` (`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).

## Scope & Result

- **56 / 56 remaining `serialization` windows upgraded to 100.00% raw-equal (`13,729 / 13,729 B`)**,
  placing all **307 / 307** x86-64 `PC32` relocations with **0 mismatches** and **0 surviving open relocations**.
- Combined with the 6 baseline raw-equal `serialization` windows (`435 B`), **62 / 62 (100.00%, `14,164 / 14,164 B`)**
  of all registered `serialization` windows in `research/byte-windows.json` now have independent 100% raw-equal placements.
- Covers all `bincode-fork` `Display`/`Debug`/encoder/decoder/error/varint windows, `TransactionWire` / `TransactionSignedWire` /
  `LogFlattenDeserializer` / `LogUnflattenDeserializer` `expecting` visitors, `RE-008` limb wire encoders (`0x2cd7d90`, `0x5821540`),
  and signing wire encoders (`0x5821f30`).

## Zero-Peeking & Immutability Discipline

`rebuild.py` resolves every target solely from semantic descriptors in `specs.json` (zero hardcoded target VAs,
zero reads of target window displacement bytes, and pinned `prior_source` descriptors so future `byte-windows.json`
promotions never disturb determinism):

1. **`.text`**: looked up by registered window ID in `research/byte-windows.json`.
2. **`.got`**: `memcpy` via `.rela.dyn` `R_X86_64_GLOB_DAT`; 11 slots via unique `.rela.dyn` `R_X86_64_RELATIVE` addend
   matching a registered window start; 3 `node115-fp-w4-5822700` slots via `+8` pairing after their unique sibling GOT slot,
   verified against `.rela.dyn`.
3. **`.rodata`**: all 74 referenced `.rodata` targets resolved by unique (`count == 1`) byte signatures across `.rodata`
   (including `DEC_DIGITS_LUT` at 208 B).
4. **`.data.rel.ro`**: all 15 Rust trait vtables resolved by `.rela.dyn` method pointer + `(size, align, has_drop)` match;
   `IntType` pointer table resolved by contiguous `.rela.dyn` match; all 6 `bincode-fork` `core::panic::Location` records
   resolved by `(file_path, line, col)` scan over `.data.rel.ro` + `.rela.dyn`.

## Reproduction & Verification

```bash
python3 research/work-items/RE-005-node115-serialization-relocations-raw-equal/rebuild.py --verify
python3 -O -m unittest -v tests/test_serialization_relocations_raw_equal_115.py
python3 tools/verify_packets.py
```

## Remaining Scope

- Unmatched first-party `serialization` FDEs outside `research/byte-windows.json` remain open; this packet does not
  mutate `research/byte-windows.json` or claim full-scope `serialization` `identity` closure.
