RE-002 · serde_json map entries for a u8 newtype (pretty and compact)
=====================================================================

- Component: dependency `vendored-crates` (serde 1.0.229, serde_json 1.0.154), registered under `foundation`; no first-party credit.
- Target: Linux x86-64 hl-node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. The captured binary was only read.
- Work list: vendored-crates part p11, issue #3929 / #11389. Shapes `366625a2e4` (2 FDEs of 344 bytes) and `a20baabf28` (2 FDEs of 561 bytes).
- Claim: 4 complete `.text` FDEs equal two compiled bodies outside relocation fields (observation). Registry: 4 new windows, 1,810 bytes, 1,654 raw-equal, shard `research/byte-windows/dep-vendored-crates-p11.json`.
- Already registered, not credited here: 0x508c300 (561) and 0x509b450 (344) match the same build but are registered from a compiled source by RE-005-json-entry-508c300.

Question
--------

Two 344-byte FDEs call the registered pretty key writer, write `: ` and then a decimal of one byte; two 561-byte FDEs do the same with the compact formatter, with the key escaping inlined around `format_escaped_str_contents`. Which source and build produce this code?

Answer
------

| Shape | Windows | Bytes each | Harness function |
| --- | ---: | ---: | --- |
| `366625a2e4` | 0x25a9df0, 0x4657950 | 344 | `<Compound<&mut Vec<u8>, PrettyFormatter> as SerializeMap>::serialize_entry::<str, MB8>` |
| `a20baabf28` | 0x25b1e40, 0x2ec0710 | 561 | `<Compound<&mut Vec<u8>, CompactFormatter> as SerializeMap>::serialize_entry::<str, MB8>` |

`MB8(u8)` has a hand-written `Serialize` that calls `serialize_u8`. It is a layout stand-in: the original field type is not known, only that its code is the same. Only the `MB8` instances are selected; the derived `DB8` in the same probe was not compared.

The compact body calls `format_escaped_str_contents::<Vec<u8>, PrettyFormatter>` in the build (identical code folded across formatters) and `format_escaped_str_contents` at 0x25bf330 / 0x2ecabd0 in the target.

Method
------

As in [RE-002-node115-p11-json-option-i64](../RE-002-node115-p11-json-option-i64/). `rebuild.py --build DIR` compiles `harness/` with rustc 1.95.0 (offline, locked, release, `lto = "thin"`, overflow checks, `-C save-temps -C symbol-mangling-version=v0`) through the fixed path `/tmp/node115-p11-json-u8-newtype` (Cargo hashes the absolute path into crate names). It keeps the selected functions and compares each with every complete #115 FDE of the same length that no other packet registers. A window is accepted when every byte outside the relocation fields is equal, the literal operand reads the same bytes and every direct call to a function of the same build lands on a complete FDE start.

Results
-------

| Metric | Value |
| --- | ---: |
| Windows (complete FDEs) | 4 |
| Bytes compared | 1,810 |
| Raw-equal bytes | 1,654 |
| Distinct compiled bodies | 2 (each reused for a second target copy) |
| Literal operands checked | 4 |
| Direct call sites whose callee FDE has the length of the compiled callee | 4 |
| Direct call sites whose callee FDE length differs | 14 (all calls to `RawVecInner::reserve::do_reserve_and_handle`: 2 per pretty window, 5 per compact window; 127 bytes compiled, 142 in #115, as in the earlier p11 packets) |
| Negative controls failing as expected | 8 (one flipped byte outside relocations; target start shifted by one) |

Two clean builds give the same record (`offline.log`).

Unknowns and limitations
------------------------

- The owning structs and field names are not traced. The windows carry the `vendored-crates` dependency tag.
- Relocation fields are compared as fields, not resolved through a link.
- No gate changes.

Reproduce
---------

```sh
python3 research/work-items/RE-002-node115-p11-json-u8-newtype/rebuild.py            # replay committed bodies
python3 research/work-items/RE-002-node115-p11-json-u8-newtype/rebuild.py --build DIR # needs rustc 1.95.0 on x86_64 Linux
python3 tools/run_tests.py --only tests/test_p11_json_u8_newtype_115.py
```
