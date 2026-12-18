# RE-002 #3929 · Which sequenced map does the sots reader clean up?

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Foundation allocation, serde_json and rust-core dependencies. Reference
19ef4f833e. RR04 partial, no gate requested. Addresses are ELF VAs.

## Evidence

The [settled history reader](../RE-001-node115-settled-history-json-admission/)
identified the first required member as sots. Replaying its full parent
FDE [0x1e8c2c0,0x1e8ebcd) finds calls to 0x1e3d400 at 0x1e8c83a and
0x1e8ca35. This is one of the JSON callers left unresolved by the
[sequenced map probe](../RE-002-i3929-elf-sequenced-map/).

The new [two-record probe](probe.rs) adapts the repository's MIT
[trading-state model](../RE-010-alt-trading-state-json-decoders/harness/l/src/exch.rs).
A sequence of (SettledOutcome, SettledOutcomeSpec) pairs gives a
765-byte serde_json deserialize_seq method and a 236-byte result
destructor. Its value occupies 176 bytes. An eight-byte key and
eight-byte stored hash give **192 bytes per bucket**. At 0x1e3d614 the
shift by six and LEA multiply capacity by 64 and then three. At +518
the reader reaches 0x23248a0. The same Vec drop loop is reached at
+122 from the destructor. It matches this build and independently
agrees with the five string positions in the
[vector release packet](../RE-001-i3906-outcome-vector-release/).
Both functions also reach its release wrapper 0x1da6080. Both landing
pad calls at reader fields +711 and +747 select the result destructor.

| Complete FDE | Raw bytes equal | Four-byte fields | Equal outside fields |
| --- | ---: | ---: | ---: |
| [0x1e3d400,0x1e3d6fd) | 660/765 | 27 | 657/657 |
| [0x1da8670,0x1da875c) | 195/236 | 11 | 192/192 |

The [records](records.json) bind unplaced sections in [body.bin](body.bin)
to their object identities, body hashes and all PC32, PLT32 and GOTPCREL
fields. Unwind comparisons agree. Both windows were absent before this
probe. Only these two dependency bodies are submitted.

The [log](offline.log) gives field offsets, kinds, linked destinations,
resolved addends, source symbols and helper comparisons. D rows show
the zero-slot compiler sections, slot offsets, addends and prior compared
byte counts. All five records agree over 128 bytes with five RELATIVE
slots. The reader's +574 field selects 0x6423aa0. Its sole +24 pointer
selects 0x2a8dff0 with PC32 +14 to the 15-byte expectation at 0x606d64.
The +587 call reaches 0x1d76fd0. Two serde_json Locations identify
read.rs 570:9 and de.rs 1750:17 at 0x64229e8 and 0x6422b68.
The two hashbrown raw/mod.rs Locations at 0x64459b0 and 0x6445938
identify 2489:9 and 169:43. Both functions use both records.
These five comparisons overlap earlier data evidence. No new data
count is claimed.

The compiler references sdallocx through GOT 0x64df4a0, whose target
addend is 0x635de30. Its body is outside this comparison. The unwind
PLT jump at 0x63f0a50 resolves via 0x64ee178 and dynamic symbol 6.
All immediate internal function destinations match outside their own
fields except peek_error at 0x1d75420 (102 target vs 207 probe) and
visit_seq at 0x2b62150 (901 vs 1,128). The result destructor has
neither mismatch. Nested helper closure and exact link placement remain
open. In particular duplicate-key handling, the User decoder and the
nominal value types are model assumptions. The matching outer bodies
do not establish the success path's complete semantics.

## Controls and replay

The full trading-state build with both added record types in its second
feature emitted a 969-byte sequence method with the 192-byte stride but
an out-of-line bucket drop. The smaller build isolates these two types.
The 104-byte QuestionSpec control gives a different 792-byte method
matching 0x1e30740 outside fields and fails for 0x1e3d400. The checker
also rejects shortened extents, changed opcodes and data bytes,
missing slots and shifted addends. The checker adapts the
[acknowledgment comparison](../RE-002-i3929-elf-ack-sequence/check.py).

Linux x86-64, Python 3.12.3, Capstone 5.0.7, Rust 1.95.0. The build
uses the locked RE-010 harness with serde_json 1.0.152, indexmap 2.7.1,
hashbrown 0.15.2, remapped vendor prefixes, ThinLTO, release O3 and
overflow checks. Two builds agreed on the saved records, bytes and
log. No captured executable or probe binary runs.

```sh
set -eu
p=research/work-items/RE-002-i3929-elf-settled-seq
for d in settled-a settled-b; do
    bash "$p/build.sh" "$d"
    python3 -B "$p/check.py" "work/$d" --check >"work/$d.log"
    cmp "$p/offline.log" "work/$d.log"
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Next compare the visitor's first pair reader at 0x1dd2f60 and the
insert path at 0x2b6c800 to separate parser and cleanup differences.
