# RE-008 #3926 | What lists does a mempool commit report?

The two commit lines follow the parent walk, newest block first. The
later delivery runs in reverse. When pending blocks or expired batches
are removed, separate lines identify what was dropped. A single block
list encoder serves both the combined record and the prune record.

Target Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `a3569771b7429e7eba40149928be90da61d165e7`.
Addresses below are ELF VAs. This is partial evidence for consensus.
The clocked writers follow the foundation allocation of the
[mempool events](../RE-008-i3926-mempool-event-reports/).
No change to a component gate.

## Evidence from the caller

[commit_paths.py](commit_paths.py) decodes the 16,437-byte frame at
0x2e157c0. Each row below follows a direct path from a clock call
through the label transfers, rollover slot and record address in RDX.
[records.json](records.json) retains the VAs, instruction counts and
path digests. The stack offsets below include the 12-byte timestamp
and alignment to +16.

| Record | Clock | Call | Writer | Record base at RSP |
| --- | --- | --- | --- | --- |
| committed | 0x2e16d9f | 0x2e17147 | 0x25f31e0 | +0x1a0 |
| committed block sizes | 0x2e171b6 | 0x2e1736b | 0x25f3940 | +0x440 |
| dropping txs | 0x2e18862 | 0x2e18a32 | 0x25f0ae0 | +0x440 |
| dropping blocks | 0x2e18c12 | 0x2e18e03 | 0x25f2170 | +0x440 |

The code appends transaction keys in 32-byte steps to the vector at
RSP+0x180. It appends the block key at +0x338 and the same key plus two
words at +0x378 before loading the parent. The two accumulators at
0x2e15fd2 add the size at `[[batch+0x38]+0x20]` and weight at `batch+0x40`
with independent unsigned saturation. The 48-byte entry stores these
at +32 and +40. The encoder 0x2e21c20 names them `n_bytes` and `weight`.

The `committed`, `block hashes` and `tx hashes` labels land at +40,
+56 and +72. The owned block vector precedes them in memory. The
transaction vector is borrowed at +88. The other three records put
the label at +16. The size vector is borrowed at +32. The two removal
records own their vectors there. Their producers test the lengths
at 0x2e18841 and 0x2e18bf1. The expiry pair has stride 44, with a
timestamp at zero and transaction key at +12.

## Implementation and comparison

[reports.rs](reports.rs) models these four rows. The drop and commit
tuples pass their block slices to one `SerializeTuple::serialize_element`
specialization. The [ordinary trait methods](trait.rs) delegate to
standard tuples. [tagged.rs](tagged.rs) implements the two pair
sequences in disposable copies of serde_core 1.0.229 and serde_json
1.0.154. It preserves the writer borrow across the label, opens the
first pair only when needed, and propagates format and write errors.

[build.py](build.py) reuses the [tuple harness and lock](../RE-012-node115-tuple-line-writers/probe/),
the [query probe](../RE-008-i3926-query-writers/) and the licensed
impl-serde formatter. It places the returning hex routine in its own
module. This retains the writer reload across that call in the slice
loop. Rust 1.95.0, LLVM 22.1.2, optimization level 3, checked overflow,
PIE, line tables, eight node codegen units and ThinLTO. A pilot with
inline threshold 6500 records decisions for the serializers, tuple
elements, sequence collectors, pair methods and keys. The tested
program and the separately retained link replay only those call
relationships and must produce identical sections and records. The
reference image supplies no compilation inputs. The default and
blanket-threshold links miss all three matched writer extents.

[verify_batch.py](verify_batch.py) follows the symbols and operands
from the tested callers. It requires whole code sections for the
STT_FUNC symbols, the full #115 unwind ranges and equal call-frame
and exception data. Each linked and target placement must reproduce
all bytes using the actual four-byte PC-relative fields with addend
−4. Locations 0x6433be0 and 0x6433bf8 identify different unreachable
arms at serde_json src/ser.rs 510:42 and 524:42. The path prefixes
differ. The checks also bind the clock table, escape data, literals,
GOT slots, and 398-byte hex formatter.

| Writer or helper | Bytes | Raw equal | Fixed equal / fixed | Fields | Exception sites |
| --- | ---: | ---: | ---: | ---: | ---: |
| 0x25f2170 | 952 | 867 | 864 / 864 | 22 | 6 |
| 0x25f3940 | 2,081 | 1,933 | 1,929 / 1,929 | 38 | 8 |
| 0x25f0ae0 | 2,135 | 1,985 | 1,983 / 1,983 | 38 | 8 |
| 0x2609fe0 | 524 | 490 | 488 / 488 | 9 | 0 |
| **Total** | **5,692** | **5,275** | **5,264 / 5,264** | **107** | **22** |

Of five selected bodies, zero are wholly raw-equal, four agree after
placement and one has unequal extents. [bodies.bin](bodies.bin)
contains the four full unplaced sections in table order. The
[registration](../../byte-windows/consensus-commit-batch-reports.json)
allocates 5,168 bytes to first-party writers and 524 to a vendored
serde_json element, following the [socket element](../RE-008-node115-stream-socket-element/).
The other links among 20 distinct matched addresses supply supporting
checks only.

The [combined record](long_tuple.bin) has 1,875 source bytes and 1,876
target bytes. After the first label loads, the build reloads the writer
and length at instructions 50 and 51. The verifier locates ten register
differences and the loop NOP (two bytes against seven). All 57 branch
edges, 36 external operands and eight exception ranges correspond by
instruction position. Both extents are preserved without an aligned
comparison, shared byte mask or byte credit.

## Offline behavior

The [observer](observe.rs) borrows the commit report and a snapshot
taken just before the call. It runs in a temporary copy of the
[321-step integration test](../../../src/node115-consensus/tests/multistep_trace.rs),
with all original assertions enabled. The [29 projected rows](observed.tsv)
use `-` for an empty transaction list. Separately, [observe.py](observe.py)
reads the [recorded steps](../RE-008-node115-consensus-multistep-trace/trace.tsv),
delivery history, batch inputs, gauges and pending-map differences.
For trace I it gets the admitted identifiers from the previously checked
[admission observations](../RE-008-i3926-mempool-event-reports/observed.tsv).
It reconstructs the rows and checks the JSON independently of the Rust
formatters. The clock is the fixture's fixed 2026-12-16T00:12:57.

At H16 the block list is b2, b1. The transactions are t2, u1, t1, t3.
The size report carries (700, 190) and (300, 170). The expired item is
x1 with its original arrival time. The pruned block is b1. Across all
traces, nine commits produced nine size reports, nine pruning reports
and two expiry reports. [check.rs](check.rs) adds 56 deterministic rows
with lengths from 0 to 1,024, repeated values, maximum u64 fields,
midnight and fractional times. The ordinary and typed programs agree
on 849,843 bytes. The escaping cases check pretty and compact tuples
and 916 output limits, including short writes.

## Reproduce

From the repository root on Linux x86-64 with Rust 1.95.0, the offline
Cargo cache, Python 3.12.3, Capstone 5.0.7 and pyelftools 0.33, run
the following commands. Only independent local programs run. The
captured node is read statically. No networked node or chain action.
Scratch builds and synthetic logs stay under `work/`.

```sh
p=research/work-items/RE-008-i3926-commit-batch-reports
export GIT_CONFIG_GLOBAL=/dev/null CARGO_NET_OFFLINE=true
sha256sum -c "$p/inputs.sha256"
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B -u "$p/build.py" --repeat --controls
python3 -B tools/run_tests.py tests --only test_commit_batch_reports_115.py
python3 -B tools/byte_window_overlaps.py
make catalogue-check
```

[offline.log](offline.log) retains compiler identity, sizes, controls,
replay results and hashes. Add `--write` only for regeneration.
The [tests](../../../tests/test_commit_batch_reports_115.py) alter
trace order, sizes and timestamps, the unmatched tuple's reloads,
each aligned object byte, extents and relocation metadata. The builds
report existing configuration warnings in the vendored chrono and
secp256k1 crates.

The clock, producer branches and layouts are static observations.
The typed rows are inferences tested with local data. The external
callee lengths at 0x14c3950, 0x1533e80 and 0x25a0120 remain different
(301/354, 328/346 and 393/492 bytes). The full commit implementation,
indirect callees and whole-image identity remain open. What allows
the first label of the combined row to reuse both live registers?
