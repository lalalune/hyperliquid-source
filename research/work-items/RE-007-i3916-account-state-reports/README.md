# RE-007 #3916 | Clearinghouse snapshots and changes

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Initial base `470d421689a68d8950d8f1b18112810dc0dc401c`.
Retested on `812a59632269232567982c2a0b0e8c8db74c7ee4`. The capture supplies static
bytes only. Addresses below are ELF VAs and ends are exclusive.

## What the untied record contains

The [line inventory](../RE-008-line-framer-census-115/evidence.json)
identified a timestamp at 0x50e0970 and left the writer untied.
The payload is an ordered batch of externally tagged clearinghouse
updates. The [typed Rust implementation](row.rs) writes these two shapes,
where `state` stands for a six-field JSON object.

```text
[time,[{"Snapshot":[[address,state], ...]}]]
[time,[{"Diff":[address,state]}, ...]]
```

The public [comparison shard](../../byte-windows/foundation-account-state-reports.json)
registers the field at **0x50993c0** and the complete batch at
**0x50e0970**. The tested and retained programs match 34 whole
functions outside their external operands, 16,937 bytes in all.
Only two intervals enter the matched total in this packet. The tag
is a vendored Serde map entry. The batch is a first-party line writer
under foundation. The clock, account fields, snapshot iterator and
nested position serializers retain their existing allocations.
Both new intervals are relocation-qualified, neither is raw-equal
and no component gate changes.

| Body | Compiled / node bytes | Result |
| --- | ---: | --- |
| Tag entry, 0x50993c0 to 0x50995e3 | 547 / 547 | 513 raw equal, 503 of 503 fixed bytes equal, 11 bound operands |
| Ordered batch, 0x50e0970 to 0x50e171c | 3,500 / 3,500 | 3,291 raw equal, 3,256 of 3,256 fixed bytes equal, 61 bound operands |
| Earlier batch control at the same address | 3,606 / 3,500 | Unequal extents, no shared mask or matched-byte count |

## From the clock to the position tag

[The static checks](origins.py) cover four calls at 0x50fce37,
0x50fdba7, 0x50fe8f7 and 0x50feeb0 to the 477-byte writer at
0x4e3ba60. The record has a 12-byte event time, a pointer at +16
and a count at +24. The other time argument controls rotation.
The call at 0x4e3bb9c reaches the 3,500-byte line body. Its first
item and loop body each distinguish two alternatives. Both see
an entry stride of 136 bytes.

- A first word equal to 0x8000000000000000 selects Snapshot. The
  pointer at +8 leads to the two-slice ring or ordered-tree traversal
  consumed by 0x500e360. Ring pairs store a 20-byte address first and
  the state at +24. The tree step at 0x513c510 returns both references.
  Empty and wrapped rings are tested, with the same logical order as
  a tree populated in reverse.
- Diff stores the 112-byte state at +0 and the address at +112.
  The serialized array puts the address first in both storage layouts.
  The address is lower-case hex, 42 bytes with the prefix. Snapshot uses
  the shared 0x4e1c250 path. Diff calls through the impl-serde slot at
  0x64e4d08. The trace checks ordering and hex width. The policy for
  choosing a snapshot or changing storage representation is outside scope.
- 0x4d54050 writes the two summaries, cross maintenance margin,
  withdrawable amount, positions and milliseconds. The positions
  vector is the first member in memory. The summary at 0x4d53900,
  amount writer at 0x57cdcf0, 654-byte position list at 0x50749d0 and
  both integer field writers have full function comparisons.

The 144-byte position rows are written through 0x4d537e0. Its first
field has key `type` and a descriptor at 0x649b9d8. The two relative
slots give the following evidence.

| Offset | Value |
| ---: | --- |
| 0 | 0x915f9a, the 14-byte name `FAssetPosition` |
| 16 | 0x915fa8, the six-byte name `oneWay` |
| 32 | variant index 0 as a four-byte integer |

The object has two absolute string relocations. The checker verifies
both strings in the object, its link and the node. The last four bytes
can be padding. The callee at 0x50993c0 loads the variant pointer and
length at +16 and +24 after the escaped key and **before** the colon.
The control loads them later and emits identical JSON, but measures
532 bytes. The position object follows through 0x50990d0 and 0x514ce10.
The latter reads the coin at +32, leverage at +56, funding at +112 and
the maximum leverage byte at +136. Tests check all eleven fields.

## Placement and limits

[The link checker](verify_report.py) follows compiler relocations
from the two callers of the same line writer. For each matched body it
checks a complete STT_FUNC, frame, exception ranges, opcode locations,
symbol roles, constants, jump slots and both the tested and node placements.
Only zero four-byte placeholders with the required relocation kind and
addend -4 are accepted. The repeat link has its own absolute function and
unwind addresses. The comparison checks the object bytes, frame contents
and evidence after independently resolving the placements.

[The initial object](writer.bin) has 58 external operands and 103 branches.
The node has 61 and 105. In the compiler output two opening brace stores
are shared between branches and the first Diff closing bracket is inline.
The node references a bracket literal and calls 0x5b2c010 for that case.
[The graph comparison](paths.py) checks both reference inventories
separately, all internal branch boundaries and nine exception ranges
per body. It traces literal punctuation and the calls that supply string,
timestamp, account and snapshot values through the line sink. Both graphs
admit the 31 expected output patterns for zero through four events.
This bounded check leaves register state, feasibility of individual
branches and longer sequences outside the proof. No processor emulation
is used.

## The ordered batch

[The second build](batch.py) reuses the same types and adds a borrowed
[view](view.rs) over the snapshot and changes. Snapshot iteration starts
in a caller-owned slot. [The formatter](account.rs) keeps the writer
borrow from the opening array through the first header. A separate
method handles later items and returns the writer for the closing
bracket. [The sink](sink.rs) keeps the rollover and event times separate.

Each link supplies its own ThinLTO inline decisions. The driver keeps
the first Diff closing bracket as a slice append. It discards an
interleaved diagnostic trace and retries the pilot if necessary.
The decisions depend on method names and source positions, before any
comparison with the ELF. These are reconstruction choices. The original
source and optimization decisions remain unknown.

The [ordered section](batch.bin) reproduces all 789 instructions after
placement, 105 internal branches and nine exception ranges. All 33
supporting section hashes match the earlier build. The
[same-length control](control.bin) iterates in the outer method and
calls a per-item helper. Its JSON is identical. The 136-byte iterator
step moves from +0x8c8 to +0x8d9 across four object-closing operations.
The [verifier](verify_report.py) checks that the 23 fixed differences
from +0x8c9 through +0x8df explain the whole mismatch. The bytes,
frame and comparison are recorded in [batch.json](batch.json).

The captured file accessor, flush path, JSON reserve and time helper
remain outside these matches. The [decimal converter](decimal.rs) models
the external call for finite inputs using ten decimal places with trimmed
zeros. The tests compare formatting of supplied amounts. They make no
claim for the balance calculations, the full formatter at 0x44a61d0,
nonfinite inputs, or live service responses.

## Build and controls

[build.py](build.py) uses Rust 1.95.0 and LLVM 22.1.2, release ThinLTO,
checked overflow and five codegen units in the node crate. The stock
build uses unmodified Serde. The other two builds use private copies
of Serde 1.0.229 and serde_json 1.0.154. In the compact map entry,
the encoder can borrow a position slice and read a millisecond count
or variant name between the key and its separator. Ordinary fields
use the default value call. The deferred control leaves the variant
on the default path. Inlining annotations preserve separate fields,
sequences and timestamp formatting. A temporary compiler wrapper selects
the PIE relocation model only for itoa 1.0.11. The two integer widths
use out-of-line digit conversion with unchanged arithmetic. No installed
toolchain or checked-in dependency is modified.

[The Rust tests](check.rs) and [Python oracle](fixture.py) agree on
5,568,852 bytes over four sets of synthetic inputs. The state test
also compiles the project's [clearinghouse writer](../../../src/node115-position-integer/clearinghouse_json.rs)
and [position writer](../../../src/node115-position-integer/position_json.rs)
unchanged, with a [data-only adapter](reply.rs).

| Set | Count | Bytes |
| --- | ---: | ---: |
| Account states | 256 | 244,914 |
| Changes, including duplicates | 259 | 530,780 |
| Snapshots and mixed batches, per representation | 57 | 4,649,982 |
| All short batch patterns | 31 | 143,176 |

The inputs cover wrapped storage, 19 sizes up to 256 entries, negative
zero, both leverage tags, present and absent prices, escaped strings,
Unicode, leap seconds and integer endpoints. Another 9,176 limits check
the accepted byte prefix on a short sink, including the final LF.
[The direct batch tests](direct.rs) repeat these limits on the new
formatter. The [ordered build log](batch.log) includes both controls.

Use Linux x86-64, Python 3.12.3, Capstone 5.0.7 and pyelftools 0.33.
Run from the repository root with the offline Cargo dependencies available.

```sh
packet=research/work-items/RE-007-i3916-account-state-reports
sha256sum --quiet -c "$packet/inputs.sha256"
(cd "$packet" && sha256sum --quiet -c MANIFEST.sha256)
CARGO_NET_OFFLINE=true python3 -B -u "$packet/build.py" --repeat --controls
CARGO_NET_OFFLINE=true python3 -B -u "$packet/batch.py" --repeat --controls
GIT_CONFIG_GLOBAL=/dev/null CARGO_NET_OFFLINE=true python3 -B tools/run_tests.py tests --only test_account_state_reports_115.py
python3 -B tools/byte_window_overlaps.py
make catalogue-check
```

[The offline log](offline.log), [unplaced field](field.bin) and
[comparison data](records.json) record the run. Only the two object files
and comparison JSON from each build are regenerated with
`--repeat --controls --write`.
[The regression tests](../../../tests/test_account_state_reports_115.py)
also reject changes to the descriptor, references, field bytes and output
markers. [Input hashes](inputs.sha256) include the preceding MIT
[tuple](../RE-012-node115-tuple-line-writers/probe/),
[query](../RE-008-i3926-query-writers/),
[L1Map](../RE-002-i3929-json-collect-seq-p10/) and
[struct](../RE-001-node115-first-party-serialize-wave4-census/) work.
Serde, serde_json, itoa and impl-serde retain their upstream licenses.
