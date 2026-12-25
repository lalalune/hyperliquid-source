# RE-012 #3911 · Registry bodies of eighteen transport functions from their plain builds

Transport, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
Static comparison only: the node was never run, and the objects compiled here are neither linked nor run.

The registry rows of these functions held bodies of builds that need an edited library source, a library release that #115
contradicts, or an added compiler pass. Four packets have since shown that ordinary builds give the same code, but they store hashes,
not bodies. This packet runs **their** harnesses, unchanged and through their own build functions, takes the compiled bodies, fills the relocation
fields and points the rows at the result. The findings about the source belong to those packets.

| Build | Packet with the harness and the explanation | Functions | Earlier build |
|---|---|---|---|
| `polls` | [lz4-release](../RE-006-node115-transport-4of4-dec24-lz4-release/README.md) | 0x2b7a290, 0x477e950, 0x477f040, 0x5ab5be0 | lz4_flex 0.14.0; now unmodified 0.11.6 |
| `peer` | [peer-ip-serializer](../RE-006-node115-transport-4of4-dec24-peer-ip-serializer/README.md) | 0x26a71c0, 0x5a2ff40 | serde_core with an added `#[inline(always)]`; now unmodified 1.0.229 with serde_json 1.0.152 |
| `greeting` | [greeting-decoder](../RE-006-node115-transport-4of4-dec24-greeting-decoder/README.md) | 0x2ce1590 | an added compiler pass |
| `channels` | [channel-constructors](../RE-006-node115-transport-4of4-dec24-channel-constructors/README.md) | 0x2cee240 to 0x2cef6e0, eleven | an edited Tokio; now unmodified 1.53.1 |

## Result

All 17,444 bytes outside the 506 relocation fields are equal, and so are the frame instructions and the exception tables. Filled with the
destinations of #115, the eighteen bodies (19,477 bytes) equal #115 byte for byte. Two builds give the same functions, relocation lists, tables and named data.

## Limits

- 0x26a71c0 and 0x5a2ff40 are two copies in #115 of one compiled function; both rows get the same compiled body with their own destinations. The
  payloads of 0x2ceea80 and 0x2ceeea0 have the same size and give the same code; which instance belongs to which address is not known.
- The names in `compiled_name` are those of the harnesses, not of #115.
- `read from #115` in [records.json](records.json) means: the destination has the right kind, but this packet does not support it independently.
  Of the 506 fields, 103 lead to data and 235 to code whose compiled content equals that of #115, 34 are imports with the
  same name, and 134 are only read. Each of the latter carries the reason in `content`, or none where the harness has no content to compare.
- The three drop calls of each channel constructor are not tied to a channel type of the node: those callees have other sizes in the harness.
  0x2cd79c0, called by 0x2ce1590, has 243 bytes in #115 and 236 in the harness.
- The channel build is Tokio 1.53.1 with only the feature `sync` in 3 codegen units, `-Clinker-plugin-lto`, the model crate in 1 unit, ten
  unrelated functions for the unit layout, and stand-in payload types. An independent check in this project found 87 other bytes with 4 Tokio units.
- The slice codec of 0x2ce1590 is hand-written, and its neighbour type is a stand-in.
- lz4_flex 0.11.4, 0.11.5 and 0.11.7 are not in the repository's vendored sources and were not compared. 0.11.6 fits; that the node uses exactly this release is not shown.
- A library source counts as unmodified when it is the published crate of `src/vendor` or of its registry copies, as the four packets check it.

## Reproduce

From this directory, with an empty `CARGO_TARGET_DIR`:

    python3 -B build.py collect   # writes compiled/*.json
    python3 -B build.py again     # a second build must give the same
    python3 -B verify.py --write  # fills the fields, writes records.json and placed.bin
    python3 -B verify.py --check --self-test

[offline.log](offline.log) holds the output. `register.py`, run from the root of the checkout, points the rows of [rows.json](rows.json) at
`placed.bin`; the old rows stay as `prior_candidate`. No gate and no owner changes.
