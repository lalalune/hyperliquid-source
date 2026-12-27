# RE-010 outcome template keywords, matched

Component `exchange`, issue #3919. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Which Rust source compiles to 0x4492f10..0x4493241 (817 bytes)? The
[earlier packet](../RE-010-node115-exchange-template-keywords/README.md) had the right length with
19 differing bytes outside relocation fields.

Result: 0 differing bytes outside relocation fields. This replaces the earlier row.

## What changed

* The optional texts are one payload `[String; 2]`, not two `String` fields. The list of texts is
  extended from an iterator over that array. With two fields, the compiler computes the address of
  the second text before it loads the list; #115 computes it after. That was the whole difference.
* The map value is one byte wide. The tree walk 0x37c50e0 addresses the values at +0x114 with
  step 1 and the child links at +0x120. The earlier packet had an eight-byte stand-in.

The meaning of the function is unchanged: each keyword of the template must appear as `{keyword}`
in the question, the description or one of the two optional texts. Otherwise the result is error
0x191 with the text "unused template keyword".

## Build

rustc 1.95.0, opt-level 3, overflow checks, thin LTO, 3 codegen units, jemalloc symbols. The error
and map types are in a second crate ([ext.rs](harness/ext.rs)). `company_*` functions keep helpers
out of line, as they are in #115. They are build devices and get no credit. A script takes the
place of the linker and keeps the objects. Nothing is linked or run.

## Operands

[records.json](records.json) lists all 15 fields with the destination read from #115 and what the
rebuild has there. [bodies.bin](bodies.bin) is the compiled body with empty fields.
[placed.bin](placed.bin) has these destinations in the fields and is the registered body.

* Equal bodies outside relocation fields: the vector growth, `<&String as Display>::fmt`,
  `format_inner`, `str` containment and `handle_alloc_error`.
* Equal data: the format template and the message.
* Named imports: allocator symbols and `_Unwind_Resume`.
* The tree walk 0x37c50e0 (`btree_map::Iter::next`) has the same node offsets in the rebuild but
  another block order: 503 bytes against 535. It is not credited here.

## Limits

The unwind record (range, frame program, personality, call-site and action tables) of the
function is equal too, measured with `tools/unwind_compare_115.py`; only the padding at its end
differs, which depends on the position in the object. With 8-byte map values the same source gives
1,395 bytes.

Names of types and fields are inferred. The meaning of the one-byte value is not known. The callers
0x448db17 and 0x448ec8c are not compared. No gate changes.

## Reproduce

```sh
python3 -B research/work-items/RE-010-i3919-template-keyword-pair/check.py            # saved bodies
python3 -B research/work-items/RE-010-i3919-template-keyword-pair/check.py --rebuild  # builds again
```

The check also changes every byte outside the fields in turn and requires that each change is found.
Raw output: [offline.log](offline.log).
