# RE-006 #3911 · Both TCP write polls from lz4_flex 0.11.6

- Component: `transport`. Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Parsed, never run. Nothing built is linked or run.
- Toolchain: rustc 1.95.0, thin LTO, overflow checks, x86-64 Linux, no compiler flag besides the path remap.
- Claim: the compiled code of four functions equals #115 outside relocation fields, their unwind records and exception tables are equal, and so
  are all lz4_flex panic Locations that they name. No registry entry and no gate changes.

## Question

[The identity closure](../RE-012-i3911-transport-identity-closure/README.md) keeps 0x5ab5be0 and 0x2b7a290 open under point 2: their registered
bodies come from a build with lz4_flex 0.14.0, but the lz4_flex Locations of #115 fit 0.11.4 to 0.11.7. With 0.11.6,
[data wave 2](../RE-006-node115-transport-4of4-dec24-data-wave2/README.md) got functions 16 and 32 bytes shorter, because the compiler dropped an
empty-dictionary argument. Why does #115 pass it?

## Result

| Function | Bytes | Symbol | lz4_flex Locations |
| --- | ---: | --- | ---: |
| 0x5ab5be0 | 4,348 | `Stream::write_body` poll | 3 |
| 0x2b7a290 | 4,755 | `Stream::write_timed` poll, body inlined | 3 |
| 0x477e950 | 1,766 | `lz4_flex::block::compress::compress_internal` | 25 |
| 0x477f040 | 1,798 | the same, with the other hash table | 25 |

All four come out of **one** program with the unmodified release 0.11.6 ([records.json](records.json), [results.tsv](results.tsv)). Their 56 operands name 30
Locations in `compress.rs` and `sink.rs`, equal in path, line and column ([locations.tsv](locations.tsv)). Line and column are results of
the build. The folder `z_vendor` is an input: it was read from #115 and is given to the compiler as a path remap.

**Why the argument stays.** A scan of `.text` for the two compressor functions and their GOT slots finds four uses in #115: one of each in each
poll. So one copy of the compressor serves both polls. In the harness it is therefore compiled in a crate below them ([codec](harness/codec/lib.rs)), and
it is called from other units, which must pass every argument. The earlier harnesses built each poll alone.

| Harness | `write_body` | `write_timed` | Copies of the compressor |
| --- | ---: | ---: | ---: |
| both polls, each calls lz4_flex itself | 4,332 | 4,675 | 2 |
| both, helper in a shared crate, not inline | 3,672 | 4,022 | 1 |
| both, `#[inline]` helper and one plain user in the shared crate; driver of `write_timed` in 1 or 2 units | **4,348** | 4,704 | 1 |
| the same, 3 units | **4,348** | 4,752 | 1 |
| **the same, 4 units (this packet)** | **4,348** | **4,755** | 1 |

## Limits

- The sources of the polls are those of [tcp-write-polls](../RE-012-node115-tcp-write-polls/README.md), and so are the stand-ins and "company" functions of
  its drivers. The number of units, the shared crate and its function `frame` are choices of the harness, not facts about the node.
- `compress.rs` is the same file in 0.11.4 to 0.11.7. This packet built 0.11.6 only and does not tell these releases apart.
- Relocation fields are not placed here. The registered bodies stay as they are; their fields were read from #115 by the earlier packet. A trial with the
  placement rules of raw-equal waves 1 to 8 left fields open or chose another copy, so there is no claim of blind placement.
- First-party Locations in the harness have its own path and line, and those of Tokio the path of this checkout.
- [results.tsv](results.tsv) has `transport` in each row because the checker takes one component. The compressor belongs to
  `foundation` and is tagged `vendored-crates` in the registry.

## Ready for the registry

`fp-transport.json` belongs to other workers and is not changed here. The remark "needs a library release that #115 contradicts; lz4_flex 0.14.0" in the
rows of 0x5ab5be0 and 0x2b7a290 can go, and so can both rows of `builds.tsv` in the closure. The labels of 0x477e950 and 0x477f040 in
`dep-vendored-crates-01.json` say 0.14.0; 0.11.6 gives the same code.

## Reproduce

    p=research/work-items/RE-006-node115-transport-4of4-dec24-lz4-release
    python3 -B $p/verify.py --self-test             # seconds, no compiler
    python3 -B $p/verify.py --rebuild --self-test   # the harness twice, about half a minute
    python3 -m unittest tests/test_transport_4of4_dec24_lz4_release_115.py

[offline.log](offline.log) is the output of the second command.
