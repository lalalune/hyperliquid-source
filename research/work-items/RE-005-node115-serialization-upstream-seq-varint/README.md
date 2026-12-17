# RE-005: five node #115 functions from bincode 2.0.1 source with fork patches (1,810 B, relocation-qualified)

- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`,
  SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` (parsed, never executed).
- Component: `serialization` (acceptance issue #3907, audit #3929). The identity gate stays false.
- Toolchain: rustc 1.95.0 (59807616e 2026-04-14), release, opt-level 3, ThinLTO, 8 codegen units, overflow checks,
  cdylib linked with `--emit-relocs --no-relax`.
- Source: unmodified bincode 2.0.1 (MIT) and unty 0.0.4 (MIT OR Apache-2.0) in `harness/vendor`, from the crates.io
  archives with SHA-256 `36eaf5d7b090263e8150820482d5d93cd964a81e4019913c972f4edcc6edb740` and
  `6d49784317cd0d1ee7ec5c716dd598ec5b4483ea832a2dced265471cc0f690ae`; CRLF line endings were converted to LF. `rebuild.py` patches a temporary copy and builds
  offline with an empty Cargo home. The element types in `harness/encode` are independently written stand-ins.

## Observations (offline.log)

| FDE | Bytes | Non-relocation bytes equal | Function |
| --- | ---: | ---: | --- |
| `0x2935ae0` | 357 | 345/345 | `varint_decode_i64::<SliceReader>` |
| `0x5659e00` | 357 | 345/345 | `varint_decode_i64::<SliceReader>` |
| `0x2935c50` | 476 | 456/456 | `varint_encode_u32::<VecWriter>` |
| `0x5826990` | 385 | 373/373 | `<VecDeque<([u8; 20], 12-byte time)> as Encode>::encode`, VecWriter |
| `0x5b56d20` | 235 | 227/227 | `<Vec<signature> as Encode>::encode`, VecWriter |

- The 16 relocations are 10 direct calls, 4 calls through GOT slots and 2 jump tables, each listed in `records.json`. Every
  callee is the start of a registered window with the expected label, and both jump tables have the compiled entries.
- `0x2935ae0` and `0x5659e00` have the same non-relocation bytes and call the same helpers, `0x58225c0` and `0x5822700`.
- Negative controls: each of six patches was left out in turn and the window it explains is no longer reproduced.
  Without the extra error variant the decoder keeps its size and differs in 3 bytes. A corrupted body is rejected.

## Inferences

- The fork's `DecodeError` has one more variant than bincode 2.0.1 before `InvalidIntegerType`. Its position among the
  earlier variants and its name are not shown by these bytes.
- The fork crate itself instantiates the `u64` varint decoder for `SliceReader`. rustc then shares the crate's
  `#[inline(never)]` cold helpers, which gives the GOT calls; without such an instance the calls are direct (355 B).
- `inline` and `inline(never)` patches on encoders steer the harness. They are not evidence of attributes in the fork.

## Unknowns and limits

- Relocations are recorded, not placed, so no raw-equal claim is made. Type names are placeholders.
- The windows are registered with `dependency: vendored-crates`: the code is upstream bincode, not first-party work.
- Not reproduced with this harness: the 96-byte-element deque encoders `0x5827930`, `0x5827ae0`, `0x5827110`, `0x5827760`,
  `0x24e84c0` and `0x24e8690`. Scratch builds reach equal sizes for all four `0x582....` windows; the best ones still
  differ in 44 and 49 bytes of register allocation.

## Reproduce

```sh
python3 -B research/work-items/RE-005-node115-serialization-upstream-seq-varint/rebuild.py --check
python3 -B research/work-items/RE-005-node115-serialization-upstream-seq-varint/rebuild.py --rebuild
python3 -B research/work-items/RE-005-node115-serialization-upstream-seq-varint/rebuild.py --negatives
python3 -B -m unittest -v tests.test_serialization_upstream_seq_varint_115
```
