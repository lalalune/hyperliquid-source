RE-001 · derived newtype Deserialize forwarders for MarginTableId and UsdcRoughNtli (MessagePack)
=================================================================================================

- Components: `risk` (3 forwarders of `MarginTableId`) and `assets` (3 forwarders of `UsdcRoughNtli`), by the components whose registered windows already name these types. First-party derived code; the rmp-serde reader they call is a separate dependency window.
- Target: Linux x86-64 hl-node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. The captured binary was only read.
- Work list: vendored-crates part p11, issue #11389. Shape `d2fcdc0177` (17-byte FDEs).
- Claim: 6 complete `.text` FDEs (102 bytes, 54 raw-equal) equal one compiled 17-byte body outside its two relocation fields, and each string operand reads the type name of the compiled function it is paired with (observation). Registry: 6 new windows in `research/byte-windows/fp-p11-newtype-shims.json`; none was registered before.

Question
--------

Six 17-byte FDEs load a 13-byte name into `rdx`, pass length 13 in `ecx` and tail-jump to a registered rmp-serde `deserialize_newtype_struct` reader. Which source produces them?

Answer
------

`#[derive(Deserialize)] struct MarginTableId(u64)` and `#[derive(Deserialize)] struct UsdcRoughNtli(u64)`, instantiated as `<T as Deserialize>::deserialize::<&mut rmp_serde::decode::Deserializer<R, C>>`. The harness (`harness/src/main.rs`) reads them as fields, optional fields and sequence elements of a MessagePack record.

| Window | Name operand | Reader (length) | Component |
| --- | --- | --- | --- |
| 0x25dfac0 | `UsdcRoughNtli` (0x5f2080) | 0x17db960 (718) | assets |
| 0x2d15d00 | `MarginTableId` (0x616a3f) | 0x17e4bb0 (768) | risk |
| 0x4483100 | `MarginTableId` (0x7d251f) | 0x2f6e330 (768) | risk |
| 0x46a8160 | `UsdcRoughNtli` (0x7db4d4) | 0x2f58130 (718) | assets |
| 0x50bf030 | `UsdcRoughNtli` (0x91bfc0) | 0x47c6cf0 (718) | assets |
| 0x5aed070 | `MarginTableId` (0x93ea19) | 0x47a8990 (768) | risk |

The inner field types, the reader type `R` and the config `C` are not identified; the forwarder bytes do not depend on them (the harness uses `u64` and `ReadRefReader<[u8]>` with the default config). The compiled reader has 707 bytes; #115 has 718- and 768-byte readers, so every tail call is counted as `callee_extent_differs`. The readers are not claimed here. The function owner table lists 0x25dfac0, 0x46a8160 and 0x50bf030 as `crate:rmp_serde` by callers (their only callers are rmp-serde code) and the other three as unknown; the attribution here follows the type.

Method
------

As in [RE-001-node115-p11-newtype-content-shims](../RE-001-node115-p11-newtype-content-shims/), with `-C llvm-args=-import-instr-limit=38` and the fixed build path `/tmp/node115-p11-newtype-rmp-shims`. A window is accepted when every byte outside the relocation fields is equal, the string operand reads the same 13 bytes as the compiled function's string, and the tail call lands on a complete FDE start.

Results
-------

| Metric | Value |
| --- | ---: |
| Windows (complete FDEs) | 6 |
| Bytes compared | 102 |
| Raw-equal bytes | 54 |
| Distinct compiled bodies | 1 (both forwarders compile to the same bytes; they differ only in the string relocation) |
| String operands checked | 6 |
| Tail calls landing on a complete FDE start (reader length differs) | 6 |
| Negative controls failing as expected | 12 (one flipped byte outside relocations; target start shifted by one) |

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
