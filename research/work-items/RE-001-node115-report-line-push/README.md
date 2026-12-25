# One report record written as a JSON line

- Component: foundation; dependencies: none. Issue: #3906.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** The complete function `0x50e1ef0..0x50e24e6` (1,526 bytes) equals a function that rustc 1.95.0 emits for the harness in this
packet: equal length, 1,419 bytes equal without masking, 31 relocation fields, and no difference outside those fields. The unwind program and
the 40-byte exception table are equal too. The stored body keeps the compiler's own fields; no target byte is written into it.

Observed:

- A buffer of 128 bytes is allocated and receives a JSON array of two elements: a time, then an array of five elements.
- The five are a string with a static address, 32 bytes as hexadecimal text, a record serialized by `0x4faed00`, an optional record serialized
  by `0x4faea70` behind a reference, or `null`, and an owned string.
- An error of the serializer is dropped and nothing is written. Otherwise the text is passed by value with a copy of the time to `0x14c38a0`.

Inferred: all names, and the source forms. A `match` that names the error gives 1,579 bytes, `let Ok(text) = .. else { return }` the length of the node.

Harness: crate `base` holds the generic writer, crate `b` the record types and one caller. `jem.rs` is an allocator with the call shape of
tikv-jemallocator. `more.rs` and `fill.rs` are not reconstructed code: they hold other instances of two library modules and eight filler functions,
whose only effect is how rustc groups functions into the 5 codegen units. The match needs `push` and `serde_json::ser::format_escaped_str` in one
unit, and `Vec::extend_from_slice` and `serialize_raw` in other units. With another grouping the function is 1,544 bytes, or further away.
The grouping was searched against the node, so it is evidence for the source of this function and none for the build layout of the node.

The operands of the node are only read to resolve the fields: [records.json](records.json) lists every field with its address. Of the 12
referents, 7 are compiled here and equal in content. Two are bound by their place alone, not by an equal body: the serializer of the round range
`0x4faed00` (same length, 1 byte differs) and the destructor of `std::io::Error` `0x50f0580` (170 bytes here, 206 in the node). The remaining
three are the unwinder and two allocator functions.

## Reproduce

From the repository root with rustc 1.95.0 and its Linux x86-64 target:

```sh
python3 -B research/work-items/RE-001-node115-report-line-push/verify.py --rebuild --controls
python3 -B tools/run_tests.py --only tests/test_report_line_push_115.py
```

`verify.py` without options replays the stored body. [offline.log](offline.log) is the output of the first command.
