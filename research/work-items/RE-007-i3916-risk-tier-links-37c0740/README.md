# RE-007 #3916 · Successor bounds during margin table load

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference commit `51380396669285a5593aaed6525116922d3c9dec`.
The [risk inventory](../RE-007-node115-risk-mapped-inventory/inventory.tsv)
cited this fold without a comparison. The new comparison covers only
the complete ELF .eh_frame range `0x37c0740..0x37c088b`.
All addresses are link-time virtual addresses.

## Evidence

- Change types: non-ui
- Test results: [offline.log](offline.log) records two clean locked Rust 1.95.0 builds, five rejected controls and three passing Rust tests on Linux x86-64.
- Proof of change: [records.json](records.json) identifies the compiler-generated Map iterator fold with the tier closure. All 331 bytes in [body.bin](body.bin) match the target directly. The object section has no relocation fields. This is a rust-core dependency of risk, with zero new first-party bytes.
- Runtime logs: [offline.log](offline.log) preserves both raw byte strings and pinned call instructions. The captured executable was only read as data.

Replay from the repository root with Python 3.12 and pyelftools 0.33.

```sh
D=research/work-items/RE-007-i3916-risk-tier-links-37c0740
python3 -B "$D/verify.py"
CARGO_TARGET_DIR="$PWD/work/tier-links" cargo +1.95.0 test --offline --locked --manifest-path "$D/Cargo.toml"
(cd "$D" && sha256sum -c MANIFEST.sha256)
```

## Observations

The [snapshot conversion](../RE-007-node115-margin-table-snapshot-load/README.md)
sets up two identical 24-byte-stride input ranges, a skip count of one,
and a terminal state of (1, 0) at `0x3896dc2..0x3896df1`. Its call
at `0x3896dfb` enters `0x3db1790`, which calls the fold at `0x3db18c1`.

At `0x37c07e0` the loop reads a successor's first word and sets a presence
flag. It writes the current lower bound, flag, next bound, deduction and
leverage byte to offsets 0, 8, 16, 24 and 32. The output advances by 40
bytes. At `0x37c0860` the exhausted iterator falls back to the terminal
pointer. The zero pointer clears the flag. Zero is also a valid present
successor bound, so comparing the bound alone would lose information.

## Interpretation and limits

The independent Rust expression zips the input with a shifted copy
followed by one absent successor. This accounts for a final unbounded row
and preserves duplicate and decreasing bounds before the later sort.
The tests use the empty, singleton, descending and duplicate shapes from
the snapshot evidence and check both strides. They use the logical None
value without assuming Rust guarantees its unused payload bytes.

The monomorphization includes the closure and the trusted vector writer.
No additional windows are claimed for either enclosing caller. The
allocator, sort, deduplication and full conversion still need separate
identity evidence. All gates remain unchanged.
