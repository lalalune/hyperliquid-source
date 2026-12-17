# RE-009 #3910 storage • rejected checkpoint references and exact selection

Linux x86-64 node #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 3389c34ef7a70d82f39b22b1bdf61c25495a9b07. Static ELF VAs.

## Evidence

Change types: non-ui

Proof of change: the old discovery scan had one grow_one edge for accepted
rows (../scan-growth/offline.log). It built no rejected list on mixed
input. On failure it copied every path into another string and the display
view formatted that list twice. The new scan_markers retains references to
individual canonical String records, parses the final component again and
skips malformed suffixes. scan_message renders both vectors before releasing
them. Exact lookup now consumes this result and suppresses scan errors.
The separate typed scan keeps canonical names for inspection as before.
Its display may repeat them since canonical generation guarantees parseable
unsigned suffixes. UTF-8 admission covers the entire joined directory path.

At 0x44693b0..0x44693da the full vector condition calls via 0x64e2180
and stores rbx at base + length * 8. 0x4469463 checks accepted length.
On success ownership of the completed rows transfers out and 0x44694a7
scales reference capacity by eight before the common free. On failure
0x44694b0 pairs rsp+0x90 and rsp with distinct Debug callbacks. The
limited display and message construction precede the sentinel store.
0x4469561 releases references, then the accepted scratch vector is
checked. At 0x44695c7 both paths release canonical strings at stride
24 and 0x446962b frees their backing allocation. At 0x4468c51 the
exact caller takes the signed negation overflow path for the sentinel
and calls through the error's first word. See the sibling scan-errors
packet for the split, formatter bodies and exact selection comparison.

Test results: both ThinLTO builds connect find_checkpoint to scan_message
and both public scans to the two growth edges. Owned growth reproduces the
prior compiler bytes. Borrowed growth at 0x16a0650 matches 94/100 raw,
92/92 excluding two operands. Its finish_grow at 0x16a0810 matches
217/233 raw and 217/217 outside four allocator operands. The compiler
shares finish_grow across layouts while the target uses distinct copies.
All 333 low-bit changes and two truncations fail, including changed rel32
destinations. records.json offsets address decoded compiler.hex bytes.
Both rust-alloc functions already have registrations. No new window or gate.

Runtime logs: offline.log contains the toolchain, raw disassembly, source
digest, comparison, fixtures and 16 tests per profile. Two runs cover ten
all-rejected sizes through 129, clipping, empty, duplicate and mixed marker
cases. The unit test checks pointer identity and malformed suffixes. The
preceding 33-size fixture reruns 66 overflow controls on this source.

## Reproduce

From root with the same offline locked packages as ../scan-growth and
Python Capstone. Only rebuilt programs run against synthetic files.

```sh
q=research/work-items/RE-009-node115-retention-row-count/rejected-references
w=$(mktemp -d work/refs.XXXXXXXX)
bash "$q/run.sh" "$w" > "$w/log"
cmp "$w/log" "$q/offline.log"
(cd "$q" && sha256sum -c MANIFEST.sha256)
```

For the historical single-edge probes in ../scan-ownership and ../scan-growth
use the base revision above, discovery source SHA-256
0dd4b24f4e12c9df5bdefe72126899956f4a78f5ecb3ad5fd9c45c27c555d572.
Their direct scan-to-growth assumption no longer holds on this revision.
The current two-edge replay supersedes that caller check.

This message projection excludes lazy logging state, native error ABI,
backtraces and unwind equivalence. The integrated exact caller measures
354 vs 518 bytes and the debug callbacks measure 526 and 529 vs 205
each. No matching claim for these or the full scan. Next isolate the
DebugList entry dispatch in this integrated build.
