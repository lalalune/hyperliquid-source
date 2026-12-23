# Debug formatter of the revm-bytecode hash cell in node #115

Linux x86-64 node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. Issue #11390.

## Result

Two complete FDEs, 1,826 bytes, match outside their relocation fields; 1,654 bytes are raw-equal.

| Start | Bytes | Probe build |
|---|---:|---|
| 0x22f4170 | 913 | sixteen codegen units |
| 0x4350900 | 913 | sixteen codegen units (same body) |

Both are `<&OnceLock<B256> as Debug>::fmt`, the formatter of the `hash` field of revm-bytecode's
`BytecodeInner` (`#[derive(Debug)]`). It prints `OnceLock(<uninit>)` or `OnceLock(0x...)`, with the 32-byte
hex encode of alloy-primitives / const-hex inlined (table loop, CPU-feature cache check, AVX2 helper call).

## Observations (offline.log)

- In #115 the only pointers to 0x22f4170 and 0x4350900 are RELA addends at the fmt slots of the vtables
  0x644a8b0 and 0x648f4c0. Those vtables are loaded by 0x2a8d4f0 and 0x4529a30, which call
  `debug_struct_field5_finish` with the names BytecodeInner, kind, bytecode, original_len, jump_table, hash.
- The probe is RE-002-node115-revm-bytecode-default with one extra line, `println!("{:?}", a)`, and two lock
  changes: const-hex 1.20.0 -> 1.14.1 and alloy-primitives 1.8.1 -> 1.7.3 (versions.tsv of RE-002-node115-data-objects
  fits const-hex 1.14.0/1.14.1 and alloy-primitives 1.5.2/1.6.1/1.7.3). Control in offline.log: with the template lock
  (const-hex 1.20.0) the formatter is 640 bytes and calls the encoder out of line.
- Masked referents checked by census.py: OnceLock, <uninit>, the lowercase hex table and the closing paren.
  The AVX2 encoder callee is 0x2a31790 in one copy and 0x47358a0 in the other; the rest of the referents are equal.
- The 195-byte caller 0x2a8d4f0 (copy 0x4529a30) is already registered (wave-20 census, label
  `<&T as Debug>::fmt`); the probe builds a 195-byte function of that name, not compared here.

## Reproduce

`bash research/work-items/RE-001-node115-rust-core-p02-bytecode-debug/run.sh` from the repository root rewrites
offline.log; `python3 research/work-items/RE-001-node115-rust-core-p02-bytecode-debug/census.py` verifies the stored
bodies against the capture. Windows: research/byte-windows/rust-core-p02-bytecode-debug.json (dependency vendored-crates).
