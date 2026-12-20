# RE-012 #3911 · Connection close and request diagnostics

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference eb7ed74dc1. All addresses are ELF VAs with exclusive ends.

## When does the address have an Ip field?

[The prior connection records](../RE-001-node115-connection-writers-2d4d2c0/)
and [rejection task](../RE-012-node115-node-runtime-rejection-task/)
placed several clocked writers. The [line census](../RE-008-line-framer-census-115/)
identified where the records go. Here the producer transfers, line
writers and serializers distinguish two JSON forms for the same four
address bytes.

| Label or event | Clocked entry | Line writer | Address in JSON | Following fields |
| --- | --- | --- | --- | --- |
| dropping connection, age limit | 0x2d4dc50 | 0x25efdc0 | Ip object | borrowed reason |
| failed peer verification | 0x2d4cc20 | 0x25f4750 | Ip object | owned text |
| connection checks timed out or handle_stream_connection | 0x2d4d540 | 0x25f0250 | string | none |
| could not read tcp greeting | 0x2d4e2a0 | 0x25f7350 | string | owned text |
| dropping connection, terminal record | 0x2d4e730 | 0x25f4170 | Ip object | text, unsigned word, timestamp |
| could not send rejection greeting | 0x4e3d890 | 0x50df590 | Ip object | owned text |
| request | 0x4e3fb80 | 0x50e29a0 | string | owned text |
| request with payload | 0x4e3db10 | 0x50e9700 | string | request, owned text |

[origins.py](origins.py) checks 15 calls across six producer FDEs.
It resolves each label, its length and register, all input stores in
the selected span, the RDX argument and the next call. The message
form stores a 16-byte label, four address bytes at +16, and 24 bytes
at +24. The age form has a second literal, `max connection age reached`.
Its slice starts at +24. The equal-length line writers for these
two forms differ in exactly two unplaced bytes, the displacements
at +0x1a9 and +0x1ad.

The terminal record moves three words before its label, the word at
+40, IPv4 at +48 and 12 bytes at +52. The line first serializes the
clock sample, then emits the label, address, string, unsigned decimal
and a second timestamp. The two time calls are at +0x6c and +0x275.
Neither the unit of the word nor the meaning of the second time is
established by these transfers.

At 0x5a616d0 the caller supplies 72 bytes. The request precedes the
label in memory. In JSON it follows the address. The 653-byte clocked
function calls 0x50e9700 at +0x191, then the line calls 0x5a80370 at
+0x15d. The [variant writer](../RE-001-node115-gossip-variant-writer/)
uses `ClientBlocks` with `start_round` followed by `end_round`, or a
single string `Peers` or `GossipStatus`. [connection.rs](connection.rs)
uses the existing [wave 3 JSON types](../RE-005-node115-transport-runtime-logic-wave3-byte-matches/jem_serde/src/main.rs).
The inferred lifetimes, source types and names apply to diagnostic
output. No request acceptance or network delivery follows from a log.

## Restoring the request checks

The line at 0x50e9700 needs an independent check of the 890-byte
request serializer. On the reference commit, the original `verify.py --controls` stops at
`regeneration mismatch: controls.json` and `relations.py` reports
`Expected ELF64 little-endian input`. The static tests were passing
a mutable bytearray to a reader that requires exact bytes. That type
error masked the intended rejections, even when the modified byte was
in a request instruction or source location.

The three mutation sites now freeze each modified copy before reading
it. The test computes the offset from the authenticated input first.
No parser check or expected record changed. The original 29 rejection
reasons, nine projections and four counterfactual results now replay.
Only the three changed source hashes in the old manifest are updated.
The commands below reproduce this part of the comparison.

```sh
v=research/work-items/RE-001-node115-gossip-variant-writer
python3 -B "$v/verify.py" --controls
python3 -B "$v/relations.py"
python3 -B tools/run_tests.py tests --only test_node115_gossip_variant_writer.py
```

## Complete source and target comparisons

| New foundation interval | Raw equal | Outside fields | Placed | Fields |
| --- | ---: | ---: | ---: | ---: |
| 0x25efdc0–0x25f0245 | 1,064 | 1,061/1,061 | 1,157/1,157 | 24 |
| 0x25f4750–0x25f4bd5 | 1,064 | 1,061/1,061 | 1,157/1,157 | 24 |
| 0x25f0250–0x25f05f4 | 854 | 852/852 | 932/932 | 20 |
| 0x25f7350–0x25f779b | 1,005 | 1,003/1,003 | 1,099/1,099 | 24 |
| 0x25f4170–0x25f4748 | 1,381 | 1,376/1,376 | 1,496/1,496 | 30 |
| 0x50df590–0x50dfa15 | 1,073 | 1,061/1,061 | 1,157/1,157 | 24 |
| 0x50e29a0–0x50e2deb | 1,015 | 1,003/1,003 | 1,099/1,099 | 24 |
| 0x50e9700–0x50e9bd3 | 1,146 | 1,131/1,131 | 1,235/1,235 | 26 |
| 0x4e3db10–0x4e3dd9d | 603 | 601/601 | 653/653 | 13 |

[The registry](../../byte-windows/transport-connection-close-reports.json)
adds eight lines and the previously open request clock, all generic
foundation instances. That is 9,985 disjoint bytes, 9,205 raw equal
and 9,149/9,149 equal outside fields. [Seven object sections](bodies.bin)
occupy 7,729 bytes. Two have separate placements in each of two
regions. The [records](records.json) use common source offsets for
the repeats and keep all nine destination maps separate.

[check_rows.py](check_rows.py) starts from the clocked and fixed-time
entries in the same executable as the tests. It follows object,
section and linked address, since the same Rust name can label
different bodies in different codegen units. The 40 target functions
require 41 comparisons. Two linked escapers reach the same target
0x50a3510. Both have to agree in full. Checks include IPv4, octet
formatting, the 890-byte variant writer, unsigned decimal, escaping,
append, growth and selected cleanup. Supporting code adds no windows.

Only zero four-byte PC32, PLT32 or GOTPCREL operands with addend −4
are placed, using destination minus field address minus four. Both
the tested link and the captured function have to match separately.
The verifier checks FDE and STT_FUNC bounds, slot and import bindings,
literal contents, source suffixes with line and column, CIE, personality,
call-frame program and exception metadata. Four extra DW_CFA_nop bytes
for alignment and build path prefix changes are allowed. The nine
placements have 209 fields and 59 exception ranges.

Eight neighboring functions in this link remain outside the result.
The [log](offline.log) records local/target sizes of 301/354 for file
access, 328/346 for flush, 442/482 for the lower buffer drop, 306/316
for both timestamp instances, 350/365 for both Ip wrappers and 231/486
for a request field. In particular, a line can call the correct Ip
wrapper while that wrapper's own result check differs. No gate change.

## Build controls and reproduction

[build.py](build.py) uses the locked [RE-012 probe](../RE-012-node115-tuple-line-writers/probe/)
and temporary serde_core 1.0.229 and serde_json 1.0.154 sources.
[Default methods](trait.rs) emit tuples. The [JSON methods](address.rs)
keep the opening bracket, label and separator under one borrow. They
use the ordinary formatter and preserve each error. The build retains
[separate formatter users](retain.rs), exposes the existing decimal
octet and escape routines and applies inline hints in the scratch
copies. No vendor tree changes. Reused sources keep their licenses.

The node crate uses the ordinary and inline-hint thresholds of 200
in its compilation. The final ThinLTO command has neither override
and takes no replay profile. Leaving the thresholds at their defaults
preserves the clock lengths but changes every line length. At 100 the
line sections agree but all eight clock sites have different extents,
including 646 instead of 653 for the request. Only the 200 build
supplies the comparison. The node's original compiler choices remain
unknown.

Linux x86-64, Python 3.12.3, Capstone 5.0.7, pyelftools 0.33, rustc
1.95.0 with LLVM 22.1.2. O3, checked overflow, line tables, PIE,
16 base units compiled as PIC and eight node units.

```sh
p=research/work-items/RE-012-i3911-connection-close-reports
sha256sum -c "$p/inputs.sha256"
(cd "$p" && sha256sum -c MANIFEST.sha256)
CARGO_NET_OFFLINE=true python3 -B -u "$p/build.py" --repeat --controls
CARGO_NET_OFFLINE=true python3 -B tools/run_tests.py tests --only test_connection_close_reports_115.py
```

The initial run added `--write`. Only the [Rust tests](check.rs)
execute, with local synthetic data. Standard and specialized builds
produce the same 11,264 rows (1,110,312 bytes). Independent checks
cover all values at each octet, the three request variants, two times,
61 unsigned boundary inputs, escaping, ownership layouts, rollover
and 558 complete or short writes. A separate build without the test
harness reproduces the result. The [Python tests](../../../tests/test_connection_close_reports_115.py)
also reject shifted inputs, swapped destinations, changed lengths,
altered fields and a one-bit change at every byte of each placement.
