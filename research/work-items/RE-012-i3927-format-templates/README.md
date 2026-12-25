# RE-012 #3927: the format templates that only node-runtime uses

- Issue: #3927 (node-runtime), data part of the identity gate
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, read as data and never run
- Claim status: observation, re-derived from the target by `templates.py --verify`
- Scope included: the templates of `format_args!` that the 889 functions of the
  [inventory](../RE-012-node115-node-runtime-function-inventory/README.md) reach, compared or not
- Scope excluded: templates with other users, texts without a placeholder, and templates whose placeholders have options

## Result

The 889 functions reach 218 templates in `.rodata`. 36 had a data window, and 16 without one are used by other components too.
The other 166 (6,986 bytes, 66 functions) are equal to what Rust 1.95.0 emits for a `format_args!` with the same text. They are
registered in `research/data-windows/fp-node-runtime-format-templates.json`.

- A template is a string of pieces with a zero byte at its end: a length and that many bytes of text, or `0xc0` for `{}`.
  rustc puts it into `.rodata.str1.1`, whose strings the linker may merge. Each of the 166 follows a zero byte.
- [records.json](records.json) has the text and the functions of each. These are the texts of the logs, errors, metric names and paths of
  node-runtime. They include those of the functions that no packet has rebuilt yet.

## What this does not show

- The texts were read from #115, and [probe.rs](probe.rs) was written from them. So the comparison confirms the encoding, the
  extents and that nothing else is in these bytes. It is no evidence for the arguments, their types or their order.
- That a function is a user means that one of its operands points to the template. The search for other users looks at every four
  bytes of `.text` that would reach a template from an operand with no immediate after it.
- No function window, owner or gate changes.

## Reproduce

```sh
P=research/work-items/RE-012-i3927-format-templates
(cd $P && sha256sum -c MANIFEST.sha256)
python3 -B $P/templates.py --verify
python3 -m unittest tests.test_node_runtime_format_templates_115
```

`--verify` also changes the first and the last byte of each template and notices all 332 changes. To build again: `--scan`
(needs numpy), `--build DIR` (a new directory, rustc 1.95.0, no dependencies), `--register`. [offline.log](offline.log) has the output.

Registered elsewhere: `0x4305c8` by `node115-dobj4-4305c8`, `0x4326ea` by `node115-dobj4-4326ea`, `0x433692` by `node115-dobj4-433692`, `0x4337e8` by `node115-dobj4-4337e8`, `0x43b947` by `node115-dobj4-43b947`, `0x43b956` by `node115-dobj4-43b956`, `0x43cb2c` by `node115-dobj4-43cb2c`, `0x440f30` by `node115-dobj4-440f30`, `0x440f3e` by `node115-dobj4-440f3e`, `0x446bca` by `node115-dobj4-446bca`. Another packet put the same function on main first, so this packet keeps its evidence without a window.
