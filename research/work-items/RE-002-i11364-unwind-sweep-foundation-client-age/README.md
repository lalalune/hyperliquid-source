# RE-001 #3906 and RE-002 #11364 · Two Foundation monitor reads

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 1dce6513e55. All coordinates below are ELF virtual addresses.
The question is whether the two reads from the earlier Foundation waves
can reproduce the entire unwind records including their trailing bytes.

## Observations

[Caller bytes and placements](placements.json) bind the two reads to
their call sites. [Raw records](records.json) retain both object pairs.
The original sources and body comparisons are in [wave 12](../RE-001-i3906-foundation-dec24-wave12/)
and [wave 21](../RE-001-i3906-foundation-dec24-wave21/).

| Callee | Caller FDE | Call | Slot | Bytes | ELF fields |
| --- | --- | --- | --- | ---: | ---: |
| 0x1567c10 | 0x1565f40 | 0x1566de0 | 0x64e1250 | 1,543 | 17 |
| 0x15880c0 | 0x5a35f50 | 0x5a35fe1 | 0x64e1378 | 1,146 | 28 |

* The client loop calls the file or directory age function with
  `ff 15 6a a4 f7 04`. It compares the dword at RSP+0xb0 with 1
  and jumps on equality to 0x1566f29, the age error branch.
* The other monitor calls the active-index reader with
  `ff 15 91 b3 aa 00`. It compares RAX with 1 and takes the
  unequal branch to 0x5a360c0. The two call sites use distinct
  result layouts.
* The default wave builds emit 88-byte object FDEs. Both have 72
  bytes of call-frame instructions. The node has 68 in each case.
  The only differing field is the four additional trailing zero bytes
  in each control's instruction sequence.
* Compiling file age inside the [client probe](../RE-001-i3906-foundation-client-monitor/)
  and the active-index reader with two root codegen units yields
  84-byte FDEs. Each object now matches range, CFI, CIE, personality,
  LSDA and type entries. Only these builds enter [results.tsv](results.tsv).
  For the index reader, runs with four and eight root units also kept
  the extra bytes. For file age the surrounding crate changes as well.
  These observations do not identify the original codegen-unit counts.

## Comparison and limits

[build.sh](build.sh) uses Rust 1.95.0 release ThinLTO, offline locked
sources and an empty Cargo home. The baseline builds use 16 root and
16 base units. The client probe has 16 root and four base units.
No linker output is used. The source revisions are 10873e821f7
and b7afc327c21 for the waves and 1c7711bb8da for the client.

Both builds of each body reproduce the previous unplaced object bytes.
[replay.py](replay.py) checks the field positions, kinds and addends
against the earlier waves. It places the signed 32-bit displacements
using the recorded destinations, explicit GOT slots for type 9 and
0x63f0a50 for the unwinder PLT entry. Every addend is -4. It compares
all placed bytes and decodes references with Capstone 5.0.7 in x86-64
detail mode. The final comparison masks no operands or CFI padding.
The previous helper gaps remain. In particular the directory listing,
file timestamp and curl output stand-ins do not establish the callee
implementations. The table and vtable addresses are previous bindings,
without a new independent data placement proof. No networking, captured
execution or probe execution occurred.

The [registry](../../../tools/unwind_registry.py) gains two exact
records. Code coverage and component gates are unchanged. Next isolate
the client loop's watch normalization and iterator cleanup. The caller
at 0x1565f40 still lacks full code equality.

## Evidence

Change types: non-ui

Test results: [Offline results](offline.log) include revision, tools,
commands, two builds, comparison, corruption tests and verification limits.

Proof of change: The two original configurations retain a four-byte
difference. Rebuilding the positive configurations reproduces the full
unwind records while preserving all 2,689 bytes after placement. The
[controls](../../../tests/test_foundation_client_age_frames_115.py)
reject substitution of the padded records, changed padding even with
a recomputed digest, wrong destinations, changed addends and omitted rows.

Runtime logs: [Offline static checks](offline.log).
