# RE-011 alloy type check failure text, 0x298a490

Component `evm`, issue #3918, code of the crate alloy-sol-types. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Which source compiles to 0x298a490..0x298a626 (406 bytes)?

Result: `Error::type_check_fail::<&'static str>` of alloy-sol-types 1.6.1 with `const_hex::encode` of const-hex 1.14.0
inlined. No byte differs outside relocation fields. Its only caller 0x298a630 (189 bytes),
`Error::type_check_fail_token::<sol_data::Address>`, comes from the same build and is equal too. That one was already
registered, so this packet only uses it as evidence for the name and for the type: it passes the text `address`.

## What decides the bytes

The harness has four codegen units. With 1, 2, 3, 5, 6, 8 or 16 the function does not have these bytes.

## Operands

[records.json](records.json) lists every field with the destination read from #115 and what the rebuild has there.
[bodies.bin](bodies.bin) has empty fields. [placed.bin](placed.bin) has these destinations in the fields and is the
registered body.

* The two character tables, the type name and the SSSE3 encoder 0x2a31790 are equal in the rebuild.
* The other fields name jemalloc, `handle_error` of RawVec, the CPU feature cache and `_Unwind_Resume`.

## Limits

rustc 1.95.0, opt-level 3, overflow checks, thin LTO. ruint is the vendored 1.20.0. No gate changes.

## Reproduce

```sh
python3 -B research/work-items/RE-011-i3918-type-check-fail-hex/check.py            # saved bodies
python3 -B research/work-items/RE-011-i3918-type-check-fail-hex/check.py --rebuild  # builds again
```

A script takes the place of the linker and keeps the objects. Nothing is linked or run. The check also changes
every byte outside the fields in turn and requires that each change is found. Raw output: [offline.log](offline.log).
