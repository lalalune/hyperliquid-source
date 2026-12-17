# RE-007 #3916 · Which writers receive the lower margin tier fields?

Component `risk`, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source reference `6668ecc362`. This checks the two existing
[wave 2](../RE-007-i3916-risk-margin-table-serde-wave2/README.md) comparisons
whose masks recorded offsets, types and addends without checking symbols or
destinations. It adds no windows, placed operands, coverage or gates.

## Evidence

All addresses are original ELF VAs. The replay parses the target .eh_frame
and extracts two complete unlinked Rust STT_FUNC sections from each build.
Each must reproduce the archived body and mask. All 22 compiler fields are
zero-filled, four bytes wide with addend -4. The comparison leaves them
unplaced. For each one it independently checks a direct E8 call (PLT32)
or a RIP-relative load (PC32), the typed Rust helper or complete object
literal, and the target address. The offline log contains both bodies in
hex and each original displacement.

| Target FDE | Raw equal | Equal outside RELA | Calls | Key references |
| --- | ---: | ---: | ---: | ---: |
| 0x274f300..0x274f5b2 | 646/690 | 646/646 | 10 | 1 |
| 0x274f5c0..0x274f71a | 302/346 | 302/302 | 8 | 3 |

* The Vec writer calls unsigned encoding at 0x25e9f10 three times and
  RawVec reserve at 0x231e050 seven times. Its load at 0x274f44e reads
  16 bytes from 0x5f6db0. The complete 21-byte object literal there is
  `maintenance_deduction`. The tail store overlaps the first chunk.
* The FallibleWriter path selects map length 0x25e7670 or array length
  0x25e7940. Both span 713 bytes. Their fix, 16-bit and 32-bit markers are
  80/de/df and 90/dc/dd respectively. Swapping them preserves all bytes
  outside RELA and both callee extents but fails this check.
* That writer passes `lower_bound` (0x5f6d99), `max_leverage` (0x5f6da4)
  and `maintenance_deduction` (0x5f6db0) to 0x25e8750. Loads at 0x274f658,
  0x274f698 and 0x274f6d6 read a qword at +0, byte at +16 and qword at +8
  respectively for 0x25e9c70. The byte load establishes width alone.
* Among the two checked sequence callers, 0x2246f20 makes three calls
  to the fallible writer and one to the Vec writer at 0x224714b.
  0x224a250 makes four calls to the Vec writer. The replay checks every
  direct call to these two destinations in both callers.

The role names follow the compiled types. No caller or helper gets byte
credit. Transitive helper implementation, original linker layout, unwind
equivalence, other callers and the table writer at 0x274e900 remain open.

## Reproduce

From the repository root with Rust 1.95.0, Python 3, Capstone and pyelftools
(versions in the log), run the following commands.

```sh
P=research/work-items/RE-007-i3916-risk-tier-bindings
python3 -B "$P/verify.py"
cargo +1.95.0 test --offline --locked --lib --manifest-path src/node115-risk-margin-table-serde/Cargo.toml
(cd "$P" && sha256sum -c MANIFEST.sha256)
```

The two builds use separate empty Cargo homes and target directories,
the pinned release profile and a no-op linker for post-ThinLTO inspection.
The library tests run separately. No captured code runs. Negative controls
redirect all 22 target fields and eight caller sites individually, inject
nonzero compiler operands, corrupt key tails, replace helper symbols,
omit records, change opcodes, truncate bodies and exchange the map/array calls.
