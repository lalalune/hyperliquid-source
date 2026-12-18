# RE-016 i3924: serde_bytes ByteArray<2048> visitor over rmp_serde (3 windows, 574 B, upstream)

Linux x86-64 node #115 (`artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).
Issue #3924. Component **evm**, dependency **vendored-crates** (serde_bytes 0.11.19 generic code; not first-party credit).
Static analysis only; the node binary was never run.

## Result

`crate/` (MIT) decodes a `serde_bytes::ByteArray<2048>` with `rmp_serde::from_slice` (rustc 1.95.0, thin LTO, 16 codegen
units; serde 1.0.229, rmp-serde 1.3.0, rmp 0.8.14 from `src/*/vendor`, serde_bytes 0.11.19 from the RE-008 state harness).
Three node FDEs equal rebuilt functions outside their relocation fields, with every destination shown equal (0 unproven):

| node FDE | bytes | rebuilt |
|---|---|---|
| `0x3fbb690` | 131 | `ByteArrayVisitor<2048>::visit_bytes` |
| `0x3fbba50` | 131 | `ByteArrayVisitor<2048>::visit_str` (same code: forwards to `visit_bytes`) |
| `0x3fbb910` | 312 | `ByteArrayVisitor<2048>::visit_seq` |

## Observations

- All three are called only from `0x31c8240` (2,046 B, not registered), in this order: `visit_map`, `visit_seq` (`0x3fbb720`),
  `visit_bytes` twice, `visit_str`, `visit_seq` (`0x3fbb910`), `visit_newtype_struct`. The rebuilt
  `rmp_serde::Deserializer::any_inner` calls the same visitors in the same order, which gives the bytes/str assignment of
  the two identical bodies. The expecting text at `0x3f146f0` is "a byte array of length {N}" with N = 2048.
- `0x31c8240` is reached from `0x2f4ae20`, called by the newtype copy `0x36c6060` from the registered
  `any_inner` for `LtHash` (`0x326a460`, component evm). Hence component evm.
- Not matched: `0x3fbb720` (481 B), the other `visit_seq` instance. Rebuilt best 121 of 129 instructions; the node calls
  `rmp_serde::decode::any_num` through the GOT while this build calls a local thin-LTO import. Codegen-unit placement, not solved.
- `0x31c8240` itself: rebuilt `any_inner` is 428 of 483 instructions equal; not registered.

Reproduce: `python3 research/work-items/RE-016-i3924-serde-bytes-bytearray-2048/verify.py --build`.
