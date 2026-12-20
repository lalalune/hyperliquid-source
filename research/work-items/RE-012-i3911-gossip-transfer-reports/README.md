# RE-012 #3911 · Gossip transfer, rejection and greeting reports

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 0b55088984. Addresses are ELF VAs with exclusive ends.

## Which labels and fields reach the timed append?

Two listener functions at 0x2accee0 and 0x2ad0db0 supply 13 observed
calls to seven clocked writers. This extends the [previous three
records](../RE-001-node115-residual-gossip-writers/) to include the
paired failure forms, the greeting and the owned rejection label.
[The producer traces](producers.py) check the string reference, actual
transfer instructions, field widths, RDX argument and both direct
calls. [The records](records.json) keep the corresponding bytes. The
observation is that each path attempts to log a report. Delivery and
later connection state are unknown.

| Label or template prefix | Clocked writer | JSON line | Fields after IP in output order |
| --- | --- | --- | --- |
| closing gossip stream because no quorum yet | 0x2d4ebd0 | 0x25ec3d0 | unsigned word |
| rejecting gossip stream because … | 0x2d4d2c0 | 0x25f4d70 | unsigned word |
| successfully sent abci_state | 0x2d4de70 | 0x25ef140 | flag, float |
| successfully sent evm kvs | 0x2d4cea0 | 0x25f65e0 | float |
| got tcp greeting | 0x2d4d0b0 | 0x25f6ee0 | flag |
| could not send abci_state | 0x2d4d9d0 | 0x25ecc10 | flag, float, message |
| could not send evm kvs | 0x2d4d750 | 0x25f0600 | float, message |

The first producer has six of the calls. The second also has the
quorum case. In each observed record the IP follows the label in
JSON. In the two failure forms the double precedes the IP in memory.
The producer writes the double at offset 16, IP at 24, optional byte
at 28 and three words of string storage at 32. For a successful
transfer the IP starts at 16 and the double at 24. The owned rejection
label occupies three words before the IP. Its prefix is part of a
format template at 0x4359f6, with the formatting call through
0x64df6e8 and the numeric source through 0x64e7328.

The line contains the timestamp and an array with the fields above,
ending in LF. All seven use the same [IP serializer](../RE-001-ip-variant-json-2ff40-115/)
at 0x26a71c0. The measurement goes to 0x2774670. The two unsigned
records share 0x25fba40. The [Rust model](gossip.rs) uses a four-byte
wrapper over IPv4, a bool, newtypes over u64 and f64, static labels and
owned strings. Lifetimes, source names, ownership types and measurement
units remain inferences.

## Resolving the census blocker

This work needs the [line census](../RE-008-line-framer-census-115/)
to check the seven candidate boundaries against the other callers of
0x14c37f0. On the reference commit, running
`python3 -B tools/line_framer_census_115.py --check` stops in the
call index with `call target requires an exact in-range int va`.
The first offending byte is at 0x141a704. Treating every E8 byte as
an instruction can read an unrelated displacement. Within these seven
rows, the E8 bytes at 0x25ecd97, 0x25ef2c7 and 0x25f70c4 are the final
ModR/M bytes of conditional moves.

[The scanner](../../../tools/line_framer_census_115.py) now discards
unrepresentable destinations while scanning unaligned byte patterns.
Standalone indexing and all original type, extent, site and packet
checks remain strict. Only the tool digest in the earlier manifest is
refreshed. Its recorded evidence is byte-identical. The old pin was
`19bc4b0146a77b1bc6b0ff031b0b9eb694dc41584f22fdd33e254edf54da2cad`.
The failing scanner on the base had digest
`e7ae40230d83c1cef162dbea1bc86e7f5d2229e9f2915602744297ae6954b5b0`.

[The independent check](census_check.py) counts 800,448 complete E8
patterns in .text, 37,394 with out-of-range computed addresses.
The RIP-relative LEA pattern has 438,704 hits and two such addresses.
These counts are byte candidates. Decoding all 96 framer extents
covers 90,579 bytes and 21,962 instructions. Each has exactly one
direct line call. All 14 rejected E8 positions in those 10 affected
frames fall strictly inside other instructions. The decoded first
values agree with the census for every bracketed row. This leaves
unrelated callers, indirect transfers and sections outside the
census open.

## Whole-function comparison

| New foundation window | Raw equal | Outside fields | Placed | Fields |
| --- | ---: | ---: | ---: | ---: |
| 0x25ec3d0–0x25ec84d | 1,058 | 1,053/1,053 | 1,149/1,149 | 24 |
| 0x25f4d70–0x25f51ed | 1,058 | 1,053/1,053 | 1,149/1,149 | 24 |
| 0x25f65e0–0x25f69ed | 953 | 949/949 | 1,037/1,037 | 22 |
| 0x25f0600–0x25f0adf | 1,147 | 1,143/1,143 | 1,247/1,247 | 26 |

These [four windows](../../byte-windows/transport-gossip-transfer-reports.json)
add 4,582 bytes following the existing ownership of generic line
writers. [The verifier](match_gossip.py) also checks all seven clocked
functions, IP and address formatting, the two number serializers,
string escaping, the append and selected release and growth paths.
Together 26 equal-extent functions span 12,368 bytes, 281 fields and
66 exception ranges. [The binary](bodies.bin) contains the unplaced
compiler sections.

Only PC32, GOTPCREL and PLT32 four-byte compiler fields with zero
placeholders and addend −4 receive the destination minus field VA
minus four. The local link and target must both reproduce the entire
function. Checks cover symbol definitions, FDE and STT_FUNC extents,
GOT and import bindings, data, source line and column with path
suffixes, exception metadata and unwind programs. Four trailing
DW_CFA_nop bytes for alignment are allowed. The linked Rust program
has two digit tables where the node shares one. Both 200-byte
contents must agree. The test and retained links use the same Rust
compiler inputs for all measured code.

### Three unequal rows

The two state lines and greeting measure 1,236/1,237, 1,448/1,449
and 1,126/1,127 bytes. At +0x180 or +0x1dd the node tests bit zero
and the compiler tests the byte against itself. Both predicates agree
for 0 and 1. They differ for 2, which is outside the Rust bool domain.
A low-bit test alone does not make other bytes valid inputs.

The verifier pairs 897 instructions in order, checks the local branch
destinations by instruction index, follows 83 external operands and
compares all 24 exception ranges by boundary. The three raw objects
are kept under `unequal`. Their lengths differ, so no aligned byte
score or window is registered. Timestamp formatting, file opening,
rotation, flushing, cadence and wider error paths remain outside this
comparison. No gate changes.

## Build and reproduce

[build.py](build.py) reuses the [clocked pair build](../RE-012-i3911-paired-report-writers/)
and the locked [RE-012 workspace](../RE-012-node115-tuple-line-writers/probe/).
Temporary copies of serde_core 1.0.229 and serde_json 1.0.154 receive
[tuple fallbacks](trait.rs) and [typed JSON methods](tagged.rs).
The latter borrow the writer across the label and first separator,
copy scalar fields before their separator and project text before
formatting it. All dependencies keep their licenses.

Each independent build generates its own positive
[LLVM inline decisions](https://github.com/llvm/llvm-project/blob/release/22.x/llvm/lib/Analysis/ReplayInlineAdvisor.cpp).
At ordinary and cold-call thresholds of 410 and 115, seven label
callers identify the writer family. The first trace retains their
label, slice extension and liner text decisions. A second link at
200 and 200 supplies the two terminal string decisions. The comparison
replays those complete compiler remarks with the normal settings.
The diagnostic processes use one CPU to keep the output lines intact.
There are no supplied instructions, target addresses in compiler inputs
or edited compiler IR. The settings are a build hypothesis. Without the
second step the EVM error line still measures 1,167 bytes. The first
control omits all replay decisions.

Use Linux x86-64, Python 3.12.3, Capstone 5.0.7, pyelftools 0.33,
Rust 1.95.0 and LLVM 22.1.2. The compiler uses O3, overflow checks,
line tables, ThinLTO, 16 PIC base units, eight node units and a PIE link.

```sh
p=research/work-items/RE-012-i3911-gossip-transfer-reports
sha256sum -c "$p/inputs.sha256"
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B tools/line_framer_census_115.py --check
CARGO_NET_OFFLINE=true python3 -B -u "$p/build.py" --repeat --controls
CARGO_NET_OFFLINE=true python3 -B tools/run_tests.py tests --only test_gossip_transfer_reports_115.py test_line_framer_census_115.py test_line_framer_census_115_identity.py
```

Initial generation also used `--write`. Only the [synthetic Rust
tests](check.rs) execute. The [log](offline.log) shows standard and
specialized builds emitting identical 1,469,052-byte files containing
14,336 reports. The tests cover every octet in each position, both
flag values, 61 unsigned boundary inputs, finite and nonfinite values,
escaping, pretty output, disabled logging, rollover and 637 short or
complete writes. [Python tests](../../../tests/test_gossip_transfer_reports_115.py)
exercise the scanner, caller inputs, damaged code, changed fields and
truncation. The captured binary is only read as data.
