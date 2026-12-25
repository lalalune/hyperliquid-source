# RE-012 #3927: the plain texts that only node-runtime uses

- Issue: #3927 (node-runtime), data part of the identity gate
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, read as data and never run
- Claim status: observation, re-derived from the target by `literals.py --verify`
- Scope included: the texts in `.rodata` that a `lea` of the 889 functions of the
  [inventory](../RE-012-node115-node-runtime-function-inventory/README.md) reaches, compared functions or not
- Scope excluded: texts with other users, texts that the code copies without a `lea`, and all data that is not text

## Result

The 889 functions reach 1,410 addresses of `.rodata` with a `lea`. 628 had a data window and 43 have other users too. Of the
rest, 430 are texts whose end is certain (9,190 bytes, 151 functions). Rust 1.95.0 emits the same bytes for a `&'static str` with
the same text. 386 of them (8,446 bytes) are registered in `research/data-windows/fp-node-runtime-text-literals.json`.

- A text has no end mark. It ends at the next address that a `lea` or a relocation of #115 reaches, or at a zero byte before that,
  or after 16 bytes in `0x450400..0x456c00`, where the linker put the constants of that size. And the code must have its length: an instruction near the `lea` has the length as an
  immediate, or twice the length plus one, the form in which `fmt::Arguments` of Rust 1.95 holds a text without placeholders.
- rustc puts a text of 4, 8, 16 or 32 bytes into a section whose constants the linker may merge. There are 12, and exactly these 12
  lie in `0x450400..0x45a400`, where #115 has its merged constants. The other 418 are sections of their own.
- [records.json](records.json) has the text and the functions of each. These are the names of metrics, tasks, fields and command line
  options, and the messages of logs and errors. They include those of functions that no packet has rebuilt yet.
- `0x92a8d9`, of the command line definition `0x564d700`, is the build that the program reports:
  `28076c144c66d3f34ca321ac85ca19f461ade137|2026-10-25 16:48:13 +0800|uncommitted=false`.

## What is left

309 addresses are no text, or their length is not beside the `lea`. Most are jump tables. They stay in the list `left` of
[target.json](target.json) and have no window here.

## What this does not show

- The texts were read from #115, and [probe.rs](probe.rs) was written from them. So the comparison confirms the extents and that
  each is one constant of rustc. It says nothing about what the code does with it.
- The search for other users looks at every four bytes of `.text` that would reach a text from an operand with no immediate after it.
- [elsewhere.json](elsewhere.json) names the other 44. PR #21088 (open on 2026-12-25) registers them from crate builds, with the
  same extents, so they have no window here.
- No function window, owner or gate changes.

## Reproduce

```sh
P=research/work-items/RE-012-i3927-text-literals
(cd $P && sha256sum -c MANIFEST.sha256)
python3 -B $P/literals.py --verify
python3 -m unittest tests.test_node_runtime_text_literals_115
```

`--verify` also changes the first and the last byte of each text and notices all 860 changes. To build again: `--scan`
(needs numpy), `--build DIR` (a new directory, rustc 1.95.0, no dependencies), `--register`. [offline.log](offline.log) has the output.
