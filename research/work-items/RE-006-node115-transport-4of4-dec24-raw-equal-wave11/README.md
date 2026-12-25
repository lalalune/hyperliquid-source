# RE-006 #3911 · Blind relocation placement of 0x480c6f0, wave 11

- Component: `transport`. Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Parsed, never run. Nothing built is run.
- Toolchain: rustc 1.95.0, thin LTO, overflow checks, x86-64 Linux.
- Claim: the compiled body with its five fields, placed without reading the window, equals #115. No registry entry and no gate changes.

## Question

[The inventory of transport](../RE-012-i3911-transport-binary-inventory/README.md) counts 0x480c6f0 (124 bytes), which the registry lists as a
`serde_core` body of a stand-in struct `S1<_>` and leaves open in its relocation fields. What is its source, and is it equal in every byte?

## Result

It is the derived `Visitor::visit_seq` of the rate limiter's configuration, over the bytes of a MessagePack binary value:

```rust
#[derive(Deserialize, Default)]
pub struct AlertConfig { pub bucket_limit_mult_threshold: usize }
```

The build of its caller 0x4bd33e0 ([source](../RE-002-node115-elf-rmp-struct-readers/), [harness](../RE-006-node115-transport-4of4-dec24-data-wave3/harness/elf-rmp-struct-readers/))
contains it. All 124 bytes are equal ([records.json](records.json), [placed.bin](placed.bin)):

| Field | Destination | Rule |
| --- | --- | --- |
| +60 | 0x64997a8, the message "struct AlertConfig with 1 element" | `range` |
| +67 | 0x64978f8, vtable of its `Expected` | `witness` |
| +78 | 0x47d2d20, `Error::invalid_length` | `sibling` |
| +114 | 0x649cef8, Location of the overflow check | `sibling` |
| +120 | import slot of `panic_const_add_overflow` | `content` |

The rules are those of [wave 8](../RE-006-node115-transport-4of4-dec24-raw-equal-wave8/README.md) and the waves before it. None was added or changed for this window.

## Limits

- `range` and `sibling` are heuristics: they take the copy that the neighbourhood suggests.
- The field name and the struct name are strings of #115. The type of the field is inferred; `u64` gives the same code.
- Whether the row belongs to `transport` or stays with the library is for the reviewer. The code is derived for a transport type.

## Reproduce

    p=research/work-items/RE-006-node115-transport-4of4-dec24-raw-equal-wave11
    python3 -B $p/verify.py --self-test             # seconds, no compiler
    python3 -B $p/verify.py --rebuild --self-test   # the harness twice, about a minute
    python3 -m unittest tests/test_transport_4of4_dec24_raw_equal_wave11_115.py

[offline.log](offline.log) is the output of the second command.
