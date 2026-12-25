# JSON reader of an uploaded indexed artifact with its two signature lists

- Component: foundation; dependencies: serde_json, serde. Issue: #3906.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** The complete function `0x1573090..0x157483d` (6,061 bytes) equals a function that rustc 1.95.0 emits for the harness in this
packet: equal length, 5,726 bytes equal without masking, 102 relocation fields, and no difference outside those fields. The unwind program and
the 264-byte exception table are equal too. The stored body keeps the compiler's own fields; no target byte is written into it.

Observed: `serde_json::de::from_trait` for a string. It reads a record of three fields (a JSON value `hvs` and the signature lists `a` and `b`)
from an object or an array, and then requires the end of the input. The reader of the record is inlined.

Inferred: the names of the types.

The record types are those of [RE-008-alt-state-type-decoders](../RE-008-alt-state-type-decoders/README.md); its files are compiled from
there by `#[path]`. Own copies are `lib.rs` and `fam.rs`, which add two callers of the string reader (feature `text-callers`), and the
workspace files. Three settings were needed:

- serde_json 1.0.152 in place of 1.0.154. The code is the same, but the node's panic location is `read.rs` 570:9, as in 1.0.152; 1.0.154 has 597:9.
- 4 codegen units for the library crate. In earlier builds with other callers the function was 6,153 bytes with 1
  unit, and with 3 units the record reader was not inlined.
- The two callers stand in a trait implemented for a serde_json type, so that rustc puts them into the unit of the function. Without them the
  function has the same length, but also returns its result pointer in `rax`, which the function of the node does not.

The unit count and the callers were searched against the node, so they are evidence for the source of this function and none for the build
layout of the node.

The operands of the node are only read to resolve the fields: [records.json](records.json) lists every field with its address. Of the 22
referents, 19 are compiled here with an equal body. `0x1575390` is `Deserializer::peek_error`, already matched in
RE-002-node115-json-reader-error-copies-link; the copy built here is longer (207 against 102 bytes) because the search for line and column is
inlined in it. The other two are the unwinder and the deallocation function of the allocator.

## Reproduce

From the repository root with rustc 1.95.0 and its Linux x86-64 target:

```sh
python3 -B research/work-items/RE-008-node115-signed-upload-json-reader/verify.py --rebuild --controls
python3 -B tools/run_tests.py --only tests/test_signed_upload_json_reader_115.py
```

`verify.py` without options replays the stored body. [offline.log](offline.log) is the output of the first command.
