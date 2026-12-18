# RE-002 node #115: serde_json sequence writers into jsonrpsee BoundedWriter

Issue #11389 (part of #3929). Node #115 only, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

**Result.** 4 functions (1,226 bytes, 3 distinct bodies) that had no window match a rustc 1.95.0 ThinLTO build of
serde_json 1.0.154 `Serializer::collect_seq` with the writer `&mut BoundedWriter` (copied from jsonrpsee-core
0.24.7 `src/server/helpers.rs`). All four are relocation-qualified; 1,010 bytes are raw-equal. `offline.log` holds the
commands and their output.

| Target | Bytes | Value written | Evidence for the element |
| --- | ---: | --- | --- |
| `0x2546170` | 207 | Vec of 48-byte elements | element writer `0x22a20c0` names `index`, `validatorIndex`, `address`, `amount` (a withdrawal) |
| `0x25777e0` | 207 | Vec of 48-byte elements | element writer `0x22cf880` names `address`, `storageKeys` (an access-list item) |
| `0x255bc60` | 213 | Vec of 560-byte elements | element writer `0x22e0590` drops an alloy-consensus value |
| `0x2586680` | 599 | `Vec<Vec<ruint::aliases::U128>>`, element writer inlined | ruint 1.18.0 `serde.rs:48:10` panic location and `LowerHex` callee `0x29fcf00` equal |

## Observations

- The writer: every target calls `std::io::Write::write_all` at `0x22f2f70`, which reads `len` at `+0x10` and a limit at
  `+0x18` of the writer and builds an `OutOfMemory` error from "Memory capacity exceeded". That string and layout are
  jsonrpsee-core `BoundedWriter { max_len, buf: Vec<u8> }`.
- `0x2586680` matches only when `Vec<Vec<U128>>` is the sole caller of the U128 serializer in the harness; with more
  callers the serializer stays out of line. This is a build device, not a claim about the number of callers in the node.
  The serialized type fits the older alloy-serde `u128_vec_vec_opt`, which collects the rows into `Vec<Vec<U128>>`.

## Not claimed

- The element writers of the first three rows are layout stand-ins (`W<6>` and `W<70>`); their identity is inferred from
  strings only. The harness copy of `BoundedWriter` and its `write_all` stand in for the target functions and are not
  compared (`stand-in` operands in `comparison.json`).
- `data` operands (the `fmt::Write` vtable of the ruint stack string and the `fmt::Error` Debug vtable) are checked only
  for their output section (`.data.rel.ro`), not their contents.
- Windows are tagged `dependency: vendored-crates` (serde_json code), component `foundation`, as in
  `RE-002-i3929-json-collect-seq-p10`, whose ELF reader this packet imports.

## Reproduce

```
python3 rebuild.py                      (replay against the target)
python3 rebuild.py --build NEW_DIR      (rebuild; must equal the stored record)
python3 tools/run_tests.py --only tests/test_json_bounded_seq_p10_115.py
```
