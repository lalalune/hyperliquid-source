# RE-008 #3926 | Requester replies and dropped streams

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All addresses are ELF VAs with exclusive ends. Only locally compiled Rust
on synthetic inputs runs. The captured programs supply data only.

## Two matched writer extents

[The clocked-writer inventory](../RE-001-node115-clocked-writers/) recovered
three equal 516-byte parents. Its children had different extents. In
particular, the small fixture at 0x50e8120 left the actual result and
range ambiguous. Resolve the calls from each producer, including the
third parent as a discriminator.

| Producer call | Clock | Label | Writer | Earlier / target | New |
| --- | --- | --- | --- | ---: | ---: |
| 0x5a7a772 | 0x4e3e230 | Rpc requester response | 0x50e8120 | 981 / 1043 | 1043 |
| 0x5a77d13 | 0x4e3e890 | Dropping tcp stream | 0x50dfef0 | 1074 / 1331 | 1331 |
| 0x5a78368 | 0x4e3f110 | Rpc connection timed out | 0x50e62e0 | 1101 / 1151 | 1178, open |

The [registry shard](../../byte-windows/consensus-borrowed-rpc-reports.json)
adds two physical intervals under foundation, following the generic
writer allocation in the earlier inventory. There is no second charge
under consensus or transport. All three clocks, dependencies and prior
query comparisons remain in their existing allocations.

| Start | End | Raw equal | Equal fixed bytes | Four-byte fields | Exception call sites |
| --- | --- | ---: | ---: | ---: | ---: |
| 0x50e8120 | 0x50e8533 | 966 | 955 | 22 | 6 |
| 0x50dfef0 | 0x50e0423 | 1236 | 1223 | 27 | 6 |

## What travels across the calls

[check_rpc.py](check_rpc.py) checks the direct calls, label addresses,
lengths, stack stores and the consumer offsets in the pinned executable.
Each clock places the record pointer at +16 next to a time value. The
call at clock +0x15c selects its own writer. Both the fixed-clock and
the wall-clock Rust entry must reach that same linked definition.

* The requester at 0x5a79730 copies the range reference to +16 and the
  result to +24. The line calls 0x4faed00 for the query and 0x59f6ce0
  for the result. That serializer compares a byte at +8, hence +32
  measured from the borrowed tuple. Value 2 forwards the first word
  to 0x5a72eb0 for `Err`. Otherwise 0x4faea70 emits the success fields
  `n` and `last_block_hash`. The count goes through 0x5077210 and
  0x50fc010. The optional hash at +8 reaches 0x5090aa0 and, when
  present, the same 0x4e1c250 as the range's `until_block_hash`.
* The server at 0x5a77350 stores the stream identifier at +16. At
  0x50e005d the formatter receives 66 bytes of space, 32 bytes of input
  and a zero trimming flag. The final string pointer and length come
  from +56 and +64. The label, encoded identifier and message each
  reach 0x50a3510 to escape the contents.
* The other server call has the socket at offset zero and the label at
  +32. Its line reaches 0x51148e0. The distinct clock and field order
  are useful controls. This child remains unequal, as does the larger
  consensus error routine (10,330 compiled bytes versus 10,812).

See also the [result argument measurements](../RE-001-i3929-result-argument-offsets/)
and the [consensus error fields](../RE-001-node115-consensus-error-fields/).
The 46-variant schema is a testable hypothesis. Only the result dispatch
and the status path above receive the complete comparison here.

## Rust implementation and checks

[report.rs](report.rs) adds borrowed records to the
[query encoder](../RE-008-i3926-query-writers/query.rs). [build.py](build.py)
uses the existing error declarations with the two widths of the shared
formatter. [trait.rs](trait.rs) defaults to ordinary tuple serialization.
In the private serde_json copy [tagged.rs](tagged.rs) takes the range
reference between the successful label and its separator, and the string
slice just before the final separator. All formatter calls propagate
errors. The stock build uses the ordinary tuples and unmodified Serde.
The sources and temporary extensions follow the MIT project probes and
the dual MIT/Apache-2.0 Serde and impl-serde implementations.
No checked-in dependency source changes.

The optimized build has twelve node codegen units, release ThinLTO,
checked overflow and a dead-store walk limit of 256. A preliminary link
uses normal and cold inlining thresholds of 410 and 115. From its
diagnostic output the build replays 14 whole compiler decisions. They
concern the two label users, vector extension and line finalization.
No addresses, bytes or match scores enter that selection. A second
compilation with a retained program in place of the test harness makes
its own choices. Both yield the same 2,374 object bytes and records.
The default link gives 656 and 1,108 bytes. The broad pilot gives
1,249 and 1,665 bytes. Neither passes the two writer extents.

The verifier follows 27 complete functions per link, including all
three clocks, the two line bodies, range and result, both decimal paths,
the optional hash and the two reserve chains. It also checks the shared
398-byte hex routine via the incoming-stream proof. Each comparison
starts at an entire compiler function section, verifies its FDE, CIE,
call-frame instructions and exception sites, and accepts only specified
zero four-byte placeholders with the required relocation kind and
addend -4. The target operand sites come from decoding the captured
instructions. The compiler symbols and the local executable establish
the other placement. Both placements must agree in full. Call-frame
padding and source path prefixes can differ. The time formatter
(306 / 316), file accessor (301 / 354), flush (328 / 346), timeout and
error targets are checked at the edge only.

## End-to-end evidence

[driver.rs](driver.rs) builds against the real net-utils
`peer-response` feature. It calls `requester_result` and
`requester_record` on eight representable [outcome vectors](../RE-012-i3911-requester-outcome/vectors.tsv)
and every length from zero through the 300-item limit. Tags 0x10
and 0x20 in the ten-vector file cannot be constructed by `PeerReply`
and are explicitly excluded. No connections or payload validation run.
[runtime.py](runtime.py) computes the expected result and JSON separately.
A test-only length and optional-hash encoding carries the 12,405 bytes
of projected data between the two Rust programs. The two empty successes,
302 nonempty successes and five missing-peer errors yield 309 exact
lines (82,696 bytes). Query inputs in these tests are synthetic.

[check.rs](check.rs) also sends 15,616 independent numeric and optional
hash combinations, 14 repeated error reports and 2,560 server reports
through the rolling sink. The independent combinations exercise the
encoder even when that status would not arise from the requester.
Both unit-test builds pass all six tests, including 608 output limits, label
escaping, mapped and scoped sockets, rollover and an inactive writer.
The four deterministic files agree across both builds (18,499 lines,
4,455,676 bytes). Dynamic timestamps are checked against the returned
clock and are outside these totals.

This leaves the full error and socket paths, general runtime integration,
scheduling, equivalence for unobserved inputs and whole-image identity
open. No component gate requested.

## Reproduce

From the root with the pinned artifact and indices, Linux x86-64,
Python 3.12.3, Capstone 5.0.7, pyelftools 0.33 and Rust 1.95.0.
The compiler and Cargo use the locked offline inputs. [offline.log](offline.log)
records standard output. The temporary directories contain only locally
built programs and data and are removed on exit.

```sh
d=research/work-items/RE-008-i3926-borrowed-rpc-reports
export COLUMNS=120 LINES=36 TERM=dumb CARGO_NET_OFFLINE=true
sha256sum --quiet -c "$d/inputs.sha256"
(cd "$d" && sha256sum --quiet -c MANIFEST.sha256)
python3 -B -u "$d/build.py" --repeat --controls > work/borrowed-rpc.log
# Only the Rust test runner's elapsed seconds can vary.
for file in "$d/offline.log" work/borrowed-rpc.log; do
  sed -E 's/finished in [0-9.]+s$/finished/' "$file" > "work/$(basename "$file").stable"
done
diff -u work/offline.log.stable work/borrowed-rpc.log.stable
cargo +1.95.0 test --message-format=short --offline --locked --manifest-path src/net-utils/Cargo.toml --features peer-response --lib peer_response
python3 -B tools/run_tests.py tests --only test_borrowed_rpc_reports_115.py
python3 -B tools/byte_window_overlaps.py
make catalogue-check
```

Only intentional regeneration uses `build.py --repeat --controls --write`.
The Python tests check both registry intervals, all 2,374 single-byte
changes, both extent changes for each body, six edits per relocation,
all three label transfers, both result arms and the recorded outcomes.
