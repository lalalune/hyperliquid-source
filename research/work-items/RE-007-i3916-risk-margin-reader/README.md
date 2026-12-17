# RE-007 #3916 · Margin table snapshot reader

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `51380396669285a5593aaed6525116922d3c9dec`. Component `risk`.
The first-party comparison covers only the MessagePack reader at ELF VAs
`0x38b6670..0x38b66c5`. It fills one previously uncompared risk bracket
in the RE-001 residual ledger. No gate change.

## Evidence

- Change types: non-ui
- Proof of change: `records.json` and `reader.bin` bind the entire 85-byte
  FDE to the unlinked Rust object. Of 85 bytes, 77 match raw and all 77
  outside the two four-byte RELA fields match. One relocation-qualified
  window, zero raw-equal windows, zero extent mismatches in this packet.
- Runtime logs: `offline.log` records static verification, the two fresh
  builds and Rust tests. Workspace paths are shortened. No capture ran.
- Test results: on Linux x86-64 run the following from the repository root.
  The verifier needs Python 3.12, pyelftools 0.33, GNU binutils 2.42 and
  Rust 1.95.0. All seven corruption controls and three Rust tests passed.

```sh
python3 research/work-items/RE-007-i3916-risk-margin-reader/verify.py
cargo +1.95.0 test --offline --locked --manifest-path src/node115-risk-margin-reader/Cargo.toml
sha256sum -c research/work-items/RE-007-i3916-risk-margin-reader/MANIFEST.sha256
python3 tools/byte_window_overlaps.py
```

The verifier creates two empty Cargo homes and target directories under
`work/`, uses `-Csymbol-mangling-version=v0` and the crate's release profile,
and extracts the complete symbol and its RELA entries from the rlib.
`--write` regenerates both comparison files. Neither operand is placed.

## Observations and interpretation

The direct call at `0x3061ec0` enters the reader. Its call at `0x38b6682`
(PLT32 +19, addend −4) selects FDE `0x3349dc0`. That visitor loads
`0x64646e0` at both `0x334a737` and `0x334b117`. The RELATIVE relocation
and length there identify the 39 bytes `struct MarginTableSerde with 3 elements`
at `0x7956b3`. The built symbol is rmp-serde's slice reader
`any_inner` instantiated with the derived MarginTableSerde visitor.

The compare against zero and JNO at `0x38b6687..0x38b668d` distinguish
the high-bit-only error niche. On error the reader forwards 32 bytes and
the niche. On success it passes the same 56-byte stack slot to the indirect
call at `0x38b66b4` (GOTPCREL +70, addend −4). The slot `0x64e4ce8`
has a RELATIVE relocation to FDE `0x3896d80`. Calls there to
`0x3db1790` and `0x3cc5bd0` anchor the conversion described in
[the snapshot evidence](../RE-007-node115-margin-table-snapshot-load/README.md).
The tests exercise linking before sorting, last duplicate wins, 64/65 distinct
bounds, truncated inputs and default metadata. Nonzero leverage is inherited
from the serde model and remains unconfirmed for this particular visitor.

## Limits

The existing serde crate's by-value From path produced 130 bytes in the
initial probe, with a second stack copy. Splitting the conversion into its
owned fields lets LLVM infer that the input address does not escape.
The new crate uses the existing wire and result types. It reconstructs the
ordered rows with a BTreeMap and chooses flat or tree storage after deduplication.
This models the result only. Helper bodies, allocation, panic paths and
unwind equivalence remain open. No library helper earns first-party credit.
The alternate FDE at `0x4d72020` calls `0x4b79c70` and is a negative control.
The next question is whether its visitor can be independently matched.
