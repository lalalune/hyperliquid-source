# RE-009 #3910 storage • byte exhaustion in both checkpoint rejection vectors

Linux x86-64 node #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base ec6e80c2f253a91dafe64d77606eeb3ca7b87680. Static ELF VAs.

## Evidence

Change types: non-ui

Proof of change: the earlier vector-escaping fixture used short names.
The parent limit check reused ABCI bodies. This replay follows both
exact-mode builds from selector +50 through adapter +63 to scan_message.
The latter inlines the budget store at +3073 and references the writer
table at +3119. The 49-byte inner template, two-byte outer template and
five-byte marker agree with 0x436987, 0x43b857 and 0x7c7014.
The scan LEA at 0x4469501 selects 0x41ca900. Its operand at +38 selects
0x6482698. Both tables have size and alignment words 16 and 8 and point
at the following complete methods. The last references the same table.

| FDE start | Role | Raw equal | Outside relocations |
|---|---|---:|---:|
| 0x14cd3b0 | limited string write | 73/73 | 73/73 |
| 0x41c6bb0 | default character write | 251/251 | 251/251 |
| 0x41c6cf0 | formatted write | 11/19 | 11/11 |
| 0x1688720 | Arguments display | 19/23 | 19/19 |
| 0x1680500 | core formatting loop | 448/448 | 448/448 |

Only three four-byte PC32 or GOTPCREL fields excluded, with destinations
checked including both calls through 0x64df6f0. The last four bodies
are Rust core dependencies. All five addresses have existing registrations.
Compiler hex offsets in records.json count decoded bytes. The 4016-byte
scan_message and inline Display sequence differ from target structure.
Neither is submitted for registration. No production edits or gate.

Test results: 802/814 raw, 802/802 outside operands, 814 single-bit
mutations and five truncations rejected per build. 44 synthetic cases
place every possible cut across two-, three- and four-byte characters,
escaped LF and escaped U+001F. With 180 bytes per row and 56 or 32
canonical aliases of 7, byte 10000 falls in row 55 of the owned list
or row 23 of the borrowed list (zero based). The oracle reads the
literal prefix and budget from the ELF and applies the continuation
test at 0x14cd3d0. UTF-8 cuts back up to three bytes. ASCII escape text
can end mid-escape. The zero test at 0x41ca949 still appends the marker.
Early cuts, missing suffixes, excess bytes and split scalars are rejected.
Each case checks both error views, exact failure, an EVM marker hit and
an adjacent miss with DbHome. Runtime logs: offline.log gives the list,
index, scalar, cut, retained length, tail bytes and full output SHA-256.

## Reproduce

From root using the exact-mode locked packages and Python Capstone.
Only rebuilt Rust executes against temporary directories.

```sh
q=research/work-items/RE-009-node115-checkpoint-scan-errors/limit-dispatch
w=$(mktemp -d work/limit.XXXXXXXX)
bash "$q/run.sh" "$w" > "$w/log"
cmp "$w/log" "$q/offline.log"
(cd "$q" && sha256sum -c MANIFEST.sha256)
```

The shared library writer dispatch is bounded here. Native error object
construction, linked layout and unwind equivalence remain open. Next
trace the two mode checks on each rejected path and the success check
in the scan itself.
