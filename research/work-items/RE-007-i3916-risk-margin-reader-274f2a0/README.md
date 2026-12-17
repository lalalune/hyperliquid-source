# RE-007 #3916 · MessagePack margin table reader

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base commit `51380396669285a5593aaed6525116922d3c9dec`.
The risk inventory listed `0x274f2a0..0x274f2f5` as a bracketed lead.
This packet compares the complete 85-byte FDE for the first time.
Addresses are ELF virtual addresses. Analysis was static throughout.

## Evidence

- Change types: non-ui
- Test results: [offline.log](offline.log) records two independent Rust 1.95.0 release builds, nine rejected corruptions and three Rust tests on Linux x86-64.
- Proof of change: [records.json](records.json) binds the two object relocations to the calls below. [body.bin](body.bin) contains the unlinked symbol. Both operands remain zero. The 77 bytes outside those fields all match, giving 77/85 raw equality.
- Runtime logs: [offline.log](offline.log) includes the command lines, instruction anchors and both full byte strings. Only the reconstruction runs.

From the repository root with Python 3.12, Capstone 5.0.7 and pyelftools 0.33:

```sh
D=research/work-items/RE-007-i3916-risk-margin-reader-274f2a0
python3 -B "$D/verify.py"
CARGO_TARGET_DIR="$PWD/work/reader" cargo +1.95.0 test --offline --locked --manifest-path "$D/Cargo.toml"
(cd "$D" && sha256sum -c MANIFEST.sha256)
```

## Observations

The caller at `0x18cab40` in FDE `0x18ca3e0` calls the reader. It passes
the output address in RDI. The reader saves that address and gives RSP
to the decoder. The entire result slot takes 56 bytes. The overflow
test following `cmp r14,[rsp]` with zero in R14 selects the error arm
when the first word equals `0x8000000000000000`. That arm copies bytes
8 through 39 and writes the sentinel. Success passes the same stack
slot to the conversion function. Both paths return the output address.

| Site | RELA field in object | Target binding |
| --- | --- | --- |
| `0x274f2b2` | +19, PLT32, addend −4 | `any_inner` for the derived MarginTableSerde visitor → FDE `0x1a05030`. Two LEAs select RELATIVE slot `0x641f100`, pointing at `struct MarginTableSerde with 3 elements` in .rodata. |
| `0x274f2e4` | +70, GOTPCREL, addend −4 | `take_table` → .got `0x64e4ce8` → RELATIVE addend `0x3896d80`. This FDE calls the successor fold producer and map builder at `0x3db1790` and `0x3cc5bd0`. |

Each field spans four bytes. The verifier decodes call sites from their
FDE starts and checks the actual slot and pointee independently. The
registry assigns no new bytes for the decoder, conversion, or dependencies.

## Interpretation and limits

The packet reuses the repository's MIT margin wire type and clearinghouse
snapshot implementation. The ordinary derived reader in the wave 2 probe
made a second stack copy and measured 130 bytes. Here `ManuallyDrop`
preserves the single input slot and the converter takes both owned fields.
The original Rust ownership expression remains unknown. The converter
uses [snapshot load](../RE-007-node115-margin-table-snapshot-load/README.md)
semantics, including successor selection before sorting and last duplicate
wins. The tests use its unsorted and duplicate vectors and compare truncated,
invalid scalar and zero-leverage diagnostics to the wire visitor.

This comparison covers only the reader. Helper byte identity, named field
compatibility, unwind equivalence beyond the extent and whole-component
identity remain open. The next nearby candidate is the 1,263-byte
`0x274e900` serializer. A same-size wave 2 probe still differs outside
relocations, including the cleanup sequence. No gate change.
