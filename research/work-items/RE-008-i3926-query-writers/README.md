# RE-008 #3926 · The RPC request and peer timeout writers

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 980099c633. All addresses are ELF VAs with exclusive ends.

## What the writers emit

The [previous comparison](../RE-008-node115-query-rows/) identified
the shared query but both parent bodies had 18 extra bytes. This
packet places both writers, both clocked callers and both fields of
that query in the same Rust test executable.

| Producer call | Label | Clocked function | Line writer | Input width | Query offset |
| --- | --- | --- | --- | ---: | ---: |
| 0x5a77eb9 | Received rpc request | 0x4e3e650 | 0x50e55f0 | 32 | 64 |
| 0x59f8b0e | Peer timed out | 0x4e40220 | 0x50e7170 | 20 | 56 |

Each line contains a timestamp and a three-element array. The array
holds the label, an identifier in lowercase hexadecimal with leading
zeros and a query object. The identifier starts at row offset 32.
Both writers call `0x4faed00`. It emits the unsigned `after_round`
at query offset 32 before the 32-byte `until_block_hash` at offset 0.
The Rust [types](query.rs) and the label-specific helper are inferences.
These observations describe local diagnostics. They do not establish
the RPC wire format or the meaning of either outer identifier.

## How the extra loads disappear

In the prior build the writer pointer and length are read again
after opening the nested array and after closing the label string.
[The new header](tagged.rs) borrows the writer once through the first
separator after the label. It uses the existing formatter and escape
routines. [The fallback](trait.rs) emits a normal tuple. Both definitions
are added only to private build copies of serde_core 1.0.229 and
serde_json 1.0.154. The source locations in the measured code retain
their original coordinates. The build also keeps `collect_str` out of
line, retains the existing clocked wrapper boundaries, and exposes the
licensed impl-serde 0.4.0 hex routine by changing its visibility.

The timing of inlining matters. [build.py](build.py) generates a
compiler trace at an inline threshold of 410. From that trace it
selects the two complete positive remarks for `begin_tagged` in the two
`put` instances. It passes those original lines to
[LLVM's inline replay](https://github.com/llvm/llvm-project/blob/release/22.x/llvm/lib/Analysis/ReplayInlineAdvisor.cpp)
at the ordinary settings. All other sites retain the regular inlining
policy. Each build generates its own decisions from Rust source before
reading the node. It neither edits compiler IR nor supplies machine-code
bytes to the compiler. The diagnostic subprocess uses one CPU so
parallel writes cannot interleave the remarks. This is a reproducible
compilation hypothesis. It does not identify the node's original flags.

* At the ordinary settings without replay the separate header remains a
  call. The request and timeout writers measure 993 and 981 bytes.
* The higher threshold alone also inlines other helpers. The writers
  measure 1,573 and 1,971 bytes.
* Replaying only the two header decisions reproduces the complete
  1,249- and 1,237-byte bodies. Modeling the round as a serialized
  newtype and retaining a second user of decimal conversion also resolves
  the earlier field and decimal differences.

## Verification

| FDE | Raw equal | Outside fields | After placement | Fields |
| --- | ---: | ---: | ---: | ---: |
| Request 0x50e55f0–0x50e5ad1 | 1,162 | 1,149/1,149 | 1,249/1,249 | 25 |
| Timeout 0x50e7170–0x50e7645 | 1,149 | 1,137/1,137 | 1,237/1,237 | 25 |
| Clocked request 0x4e3e650 | 531 | 529/529 | 573/573 | 11 |
| Clocked timeout 0x4e40220 | 519 | 517/517 | 561/561 | 11 |
| Query 0x4faed00 | 257 | 253/253 | 281/281 | 7 |
| Round field 0x50783d0 | 449 | 442/442 | 486/486 | 11 |
| Hash field 0x5073b20 | 399 | 394/394 | 430/430 | 9 |

Only the [two foundation lines](../../byte-windows/consensus-query-writers.json)
are new windows. [verify.py](verify.py) checks the incoming instructions
and labels. It follows the actual executable calls from the clocked
functions and the fixed-time test entries into the same two line
writers. A locally defined destructor is resolved in its own codegen
unit. A mangled name alone can refer to multiple unequal sections.
Two identical reserve bodies call distinct copies of `finish_grow`.
Their respective caller chains stay distinct after linking.

[The raw sections](bodies.bin) and [comparison records](records.json)
cover 21 complete functions. The separate
[impl-serde check](../RE-008-i3926-incoming-stream-writer/match.py)
compares the 398-byte formatter and its 15 fields. Together these span
8,649 bytes, 211 four-byte PC32, PLT32 or GOTPCREL fields with addend
−4 and 37 exception ranges. Each zero operand receives its destination
minus field address minus four. The test repeats placement for both
the local executable and node. It checks the actual target FDEs,
call-frame programs, CIEs, personalities and exception tables. Four
additional trailing DW_CFA_nop bytes used for alignment are allowed.
The checks cover literal data, imports, dynamic slots, formatter tables
and source file suffixes with line and column. Build path prefixes differ.

The [offline log](offline.log) also keeps the unmatched edges. In order,
the local and target sizes are 306/316 for timestamp collection, 301/354
for lazy file opening, 328/346 for buffer flush, 395/387 for rollover,
279/342 for liner construction, 105/416 for the time gate and 263/277
for the cold write path. No full-node or acceptance gate change.

## Reproduce

Linux x86-64, Python 3.12.3, Capstone 5.0.7, pyelftools 0.33, rustc
1.95.0 and LLVM 22.1.2. The release links use O3, overflow checks,
ThinLTO, PIE, line tables, 16 base codegen units and eight node units.
The locked workspace and MIT writer sources are from
[RE-012](../RE-012-node115-tuple-line-writers/probe/). Dependencies
retain their existing licenses.

```sh
p=research/work-items/RE-008-i3926-query-writers
sha256sum -c "$p/inputs.sha256"
(cd "$p" && sha256sum -c MANIFEST.sha256)
CARGO_NET_OFFLINE=true python3 -B -u "$p/build.py" --repeat --controls
CARGO_NET_OFFLINE=true python3 -B tools/run_tests.py tests --only test_query_writers_115.py
```

The initial build added `--write`. Only the independent [Rust tests](check.rs)
run in temporary storage. Standard and specialized Serde emit identical
fixed-clock files for 31,232 rows. The checks exercise 61 unsigned decimal
boundary values, every byte value at every identifier position, escaping,
compact and pretty output, a dated file rollover and 389 complete or
short writes to an in-memory sink. [The Python tests](../../../tests/test_query_writers_115.py)
also mutate each object byte, both extents and every field attribute.
No captured binary runs and no network connection is made by the tests.
