RE-001 · derived newtype MessagePack Deserialize forwarders (MarginTableId, UsdcRoughNtli, DestinationChainId, AbstractionReturns)
================================================================================================================================

- Components: `risk` (3 forwarders of `MarginTableId`), `exchange` (3 of `AbstractionReturns`, moved from risk in RE-001-node115-function-owners/moved-windows.tsv), `assets` (3 of `UsdcRoughNtli`) and `evm` (3 of `DestinationChainId`). `MarginTableId` and `UsdcRoughNtli` follow the components whose registered windows name these types; `AbstractionReturns` and `DestinationChainId` follow the function owner table (callers-first-party). First-party derived code; the rmp-serde reader they call is a separate dependency window.
- Target: Linux x86-64 hl-node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. The captured binary was only read.
- Work list: vendored-crates part p11, issue #11389. Shape `d2fcdc0177` (17-byte FDEs).
- Claim: 12 complete `.text` FDEs (204 bytes, 109 raw-equal) equal a compiled 17-byte body outside its two relocation fields, and each string operand reads the type name of the compiled function it is paired with (observation). Registry: 12 new windows in `research/byte-windows/fp-p11-newtype-shims.json`; none was registered before.

Question
--------

Twelve 17-byte FDEs load a 13- or 18-byte name into `rdx`, pass its length in `ecx` and tail-jump to a registered rmp-serde `deserialize_newtype_struct` reader. Which source produces them?

Answer
------

`#[derive(Deserialize)]` newtype structs `MarginTableId(u64)`, `UsdcRoughNtli(u64)`, `DestinationChainId(u64)` and `AbstractionReturns(Vec<u64>)`, instantiated as `<T as Deserialize>::deserialize::<&mut rmp_serde::decode::Deserializer<R, C>>`. The harness (`harness/src/main.rs`) reads them as fields, optional fields and sequence elements of a MessagePack record.

| Window | Name operand | Reader (length) | Component |
| --- | --- | --- | --- |
| 0x25dfac0 | `UsdcRoughNtli` (0x5f2080) | 0x17db960 (718) | assets |
| 0x2d15d00 | `MarginTableId` (0x616a3f) | 0x17e4bb0 (768) | risk |
| 0x4483100 | `MarginTableId` (0x7d251f) | 0x2f6e330 (768) | risk |
| 0x46a8160 | `UsdcRoughNtli` (0x7db4d4) | 0x2f58130 (718) | assets |
| 0x50bf030 | `UsdcRoughNtli` (0x91bfc0) | 0x47c6cf0 (718) | assets |
| 0x5aed070 | `MarginTableId` (0x93ea19) | 0x47a8990 (768) | risk |
| 0x240eed0 | `DestinationChainId` | 0x17d5450 (768) | evm |
| 0x44cac30 | `DestinationChainId` | 0x2f43df0 (768) | evm |
| 0x592afa0 | `DestinationChainId` | 0x479b490 (768) | evm |
| 0x274e320 | `AbstractionReturns` | 0x17c79c0 (2029) | exchange |
| 0x446b580 | `AbstractionReturns` | 0x2f4de90 (2029) | exchange |
| 0x5aeb640 | `AbstractionReturns` | 0x47cf1a0 (1722) | exchange |

The inner field types, the reader type `R` and the config `C` are not identified; the forwarder bytes do not depend on them (the harness uses `u64`, `Vec<u64>` for `AbstractionReturns`, and `ReadRefReader<[u8]>` with the default config). The compiled `u64` reader has 707 bytes; #115 has 718-, 768-, 1722- and 2029-byte readers, so every tail call is counted as `callee_extent_differs`. The readers are not claimed here. The function owner table lists 0x25dfac0, 0x46a8160 and 0x50bf030 as `crate:rmp_serde` by callers (their only callers are rmp-serde code) and the three `MarginTableId` forwarders as unknown; for those six the attribution follows the type.

Method
------

As in [RE-001-node115-p11-newtype-content-shims](../RE-001-node115-p11-newtype-content-shims/), with `-C llvm-args=-import-instr-limit=38` and the fixed build path `/tmp/node115-p11-newtype-rmp-shims`. A window is accepted when every byte outside the relocation fields is equal, the string operand reads the same bytes as the compiled function's string, and the tail call lands on a complete FDE start.

Results
-------

| Metric | Value |
| --- | ---: |
| Windows (complete FDEs) | 12 |
| Bytes compared | 204 |
| Raw-equal bytes | 109 |
| Distinct compiled bodies | 2 (one per name length; same-length names differ only in the string relocation) |
| String operands checked | 12 |
| Tail calls landing on a complete FDE start (reader length differs) | 12 |
| Negative controls failing as expected | 24 (one flipped byte outside relocations; target start shifted by one) |

Two clean builds give the same record (`offline.log`).

Unknowns and limitations
------------------------

- Inner types, reader and config types are not identified. The readers are not reproduced here.
- Relocation fields are compared as fields, not resolved through a link.
- No gate changes.

Reproduce
---------

```sh
python3 research/work-items/RE-001-node115-p11-newtype-rmp-shims/rebuild.py            # replay committed bodies
python3 research/work-items/RE-001-node115-p11-newtype-rmp-shims/rebuild.py --build DIR # needs rustc 1.95.0 on x86_64 Linux
python3 tools/run_tests.py --only tests/test_p11_newtype_rmp_shims_115.py
```
