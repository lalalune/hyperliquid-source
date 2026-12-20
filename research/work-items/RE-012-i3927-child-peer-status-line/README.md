# RE-012 #3927 · From a changed child-peer map to the recorded line

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference d6c9482c38. Addresses are ELF VAs with exclusive ends.

## What triggers a report?

The [previous runtime comparison](../RE-012-node115-gossip-child-status/)
matched the tree step, IPv4 conversion and peer status in separate builds.
The IP wrapper, equality paths and enclosing sequence still differed.
The [task reconstruction](../RE-012-node115-child-peers-status/) covered
the poll and cache replacement. The writer was an opaque boundary in
that probe. This packet compares the decision and both storage paths
through the compact JSON append in one executable.

At 0x5a61f08 the task calls 0x4fac310 to copy a snapshot. When there is
a previous one, 0x5a61f23 calls 0x4e06b40, which checks both lengths
before passing two cursors to 0x4e56dc0. The branch at 0x5a61f2a takes
the report path for inequality. The first snapshot is reported even
when empty. Equal ordered entries in different storage forms compare
equal and leave the cache alone.

At 0x5a61fd4 the producer tries to acquire the writer. Inside that
region the LEA at 0x5a61fe3 selects the 18 bytes `child_peers status`
at 0x93ab82. The slice goes to RSP+8 and +16, followed by R13 at +24.
RDX supplies the descriptor at 0x5a6200a. The unlock begins at
0x5a62013. This check concerns the observed call path. It leaves
contention and scheduling outside the comparison.

## How the bytes are ordered

0x4e3f760 takes the time and calls the line writer at +0x165.
The row calls the timestamp and label formatters, loads a pointer
from +32 at 0x50e7da4 and constructs a nine-word cursor. The call at
0x50e7e86 enters the sequence. The successful row writes LF at
0x50e7f8a and calls 0x14c37f0 at 0x50e7fa0.

| Sequence calls | Destination | Value |
| --- | --- | --- |
| 0x5045962, 0x5045a53, 0x5045b97 | 0x5135900 | Next B-tree entry |
| 0x5045995, 0x5045ab0 | 0x5a2ff40 | IPv4 key inside an Ip object |
| 0x50459c8, 0x5045ae7 | 0x4fac950 | Status object |

Cursor tag 2 selects the two contiguous spans of a ring. The sequence
uses a 24-byte stride and locates the status at +8. Within that
status, the flag at +8 is emitted under `verified` before the word at
+0 under `connection_count`. The flag writer tests bit zero. Only
valid bool values enter the typed tests. The count uses the full u64
domain. The log and the Peers reply carry the same observed data.
The flag alone does not identify a validator.

## Whole-function results

| Target | Raw equal | Outside fields | Placed | Fields |
| --- | ---: | ---: | ---: | ---: |
| Length and cursors 0x4e06b40 | 405 | 403/403 | 407/407 | 1 |
| Pairwise equality 0x4e56dc0 | 1,619 | 1,619/1,619 | 1,651/1,651 | 8 |
| Clocked entry 0x4e3f760 | 479 | 477/477 | 521/521 | 11 |
| **Line 0x50e7c90–0x50e8120** | **1,097** | **1,088/1,088** | **1,168/1,168** | **20** |
| **Sequence 0x50457f0–0x5045cec** | **1,223** | **1,208/1,208** | **1,276/1,276** | **17** |
| Tree step 0x5135900 | 532 | 532/532 | 548/548 | 4 |
| IP wrapper 0x5a2ff40 | 333 | 333/333 | 365/365 | 8 |
| Status 0x4fac950 | 257 | 253/253 | 281/281 | 7 |
| Flag 0x5079cc0 | 502 | 495/495 | 535/535 | 10 |
| Count 0x5077210 | 455 | 448/448 | 492/492 | 11 |
| Decimal 0x50fc010 | 295 | 294/294 | 322/322 | 7 |

[Two new windows](../../byte-windows/network-child-peer-status-line.json)
store [complete unplaced sections](bodies.bin) and [operand and unwind
records](records.json). The 1,168-byte diagnostic line belongs to
foundation. The 1,276-byte Serde sequence follows the [existing
collect_seq attribution](../RE-002-i3929-json-collect-seq-p10/) as
`vendored-crates`, with zero first-party byte credit. The clock,
equality routines and other helpers add no new windows.

The [verifier](check_status.py) checks both caller paths in the
executable that ran the tests, following defined symbols to their
actual codegen units. The comparison covers 25 complete FDEs,
11,090 bytes, 209 fields and 34 exception ranges. Only four-byte PC32,
PLT32 and GOTPCREL compiler operands with addend −4 and zero placeholders
are placed. Destination minus field VA minus four must recover both
the local executable and the target under their respective link maps.
The verifier checks literal and import identity, relative slots, file
suffixes with location coordinates, CIE, personality, call-frame
programs and exception tables. Build root prefixes may differ. Four
trailing DW_CFA_nop alignment bytes are allowed.

The [log](offline.log) retains different extents for file access
(301/354), flush (328/346) and timestamp formatting (306/316) in this
link. The probe does not establish the original generic parameters,
compiler settings or full-node identity. No gate changes.

## Implementation and counterexamples

[report.rs](report.rs) combines the [latency map](../RE-008-i3926-latency-writer/)
with a borrowed report and a derived status structure. Its debug
observer checks strict key order. The comparison passes each iterator
inside a view to a separate equality function. Both paths use the
standard tree iterator directly. The test crate also consumes the
serializer with an owned output vector, keeping decimal conversion
shared. Removing that consumer changes the count field to 393 bytes.

[build.py](build.py) uses the [locked workspace](../RE-012-node115-tuple-line-writers/probe/)
and [borrowed pair method](../RE-012-i3911-paired-report-writers/).
The only further change to temporary Serde sources is a no-inline
hint for `collect_seq`. A diagnostic build with inline threshold 410
supplies one positive remark for `begin_tagged` into `put`. The
ordinary ThinLTO link replays the complete compiler remark. The
diagnostic subprocess uses one CPU to prevent interleaved messages.
Without replay the label remains separate and the line measures 940
bytes. No compiler input is derived from captured instructions.

The [poll controls](../RE-001-node115-gossip-peer-status-report/) were
blocked on the reference commit. A mutable changed copy reached the
reader that requires immutable bytes, causing the intended rejection
messages to be lost. The control and relation probes and their test
now freeze the changed bytes. The original three FDEs, all 31 rejection
reasons and the counterfactuals reproduce without changing the reader or
the expected data. Only the three changed source pins were refreshed.

## Reproduce

Linux x86-64, Rust 1.95.0, LLVM 22.1.2, Python 3.12.3, Capstone 5.0.7
and pyelftools 0.33. The release links use O3 with overflow checks,
line tables, five node codegen units, 16 base units, PIC for base
and PIE for the executable. Existing sources retain their licenses.

```sh
p=research/work-items/RE-012-i3927-child-peer-status-line
sha256sum -c "$p/inputs.sha256"
(cd "$p" && sha256sum -c MANIFEST.sha256)
CARGO_NET_OFFLINE=true python3 -B -u "$p/build.py" --repeat --controls --runtime
CARGO_NET_OFFLINE=true python3 -B tools/run_tests.py tests --only test_child_peer_status_line_115.py test_node115_gossip_peer_status_report.py
v=research/work-items/RE-001-node115-gossip-peer-status-report
python3 -B "$v/verify.py" --controls
python3 -B "$v/relations.py"
```

Initial generation used `--write`. [The tests](check.rs) independently
read the [recorded synthetic cases](../RE-012-node115-gossip-child-status/cases.tsv).
All 324 snapshots and 12,536 entries reproduce 289 reports and 35
skips, including the final empty wrapped snapshot. The 815,216-byte
log agrees between stock, specialized and debug builds. The independent
[runtime replay](runtime.py) compiles the existing node-runtime library
and driver, compares all 324 decisions and 126,950 Peers reply bytes,
and requires the entire hourly file to agree with the tested line writer.

Additional tests exercise 2,048 single-entry arrays, every address octet
at each position, both flags, 61 unsigned boundary values, 489 output
limits, disabled logging and rollover. [Python controls](../../../tests/test_child_peer_status_line_115.py)
mutate every stored byte, field attributes and both extents. All executed
programs are independent builds using local data. The captured artifact
is read only as an ELF file.
