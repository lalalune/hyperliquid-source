# RE-002 · #3929 · Serde sequence and optional JSON values

Linux x86-64 node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The [same-extent census](../RE-002-i3929-harness-same-extent-census/)
left one unequal literal each for two Serde specializations. The
application record names are recoverable from the native reader
arguments. This packet checks whether instantiating the actual
public generic implementations reproduces those literals.

| Generic method | Start | Size | Previous raw | Current raw | Literals | RELA |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| VecVisitor for BugAlertAck | 0x151b190 | 501 | 456 | 457 | 453 | 12 |
| Option for Range | 0x22a83b0 | 394 | 369 | 370 | 370 | 6 |
| VecVisitor for Point | 0x2685be0 | 361 | | 329 | 329 | 8 |

Only the three generic `serde_core` methods above count here.
They cover 1,256 bytes, 1,156 directly equal including 1,152
literal bytes. All 26 four-byte compiler relocations retain their
unmodified values. No body is raw exact. The linked operands and
complete dependencies remain open.

## Type evidence and controls

Each whole STT_FUNC is tested against every ELF .text FDE of matching
length. [comparison.json](comparison.json) records the domains in
ascending address order with scores giving raw agreement and the count
of literal differences. It preserves all five qualifying comparisons
across 238 candidates. Name and two-key tables are checked from Rust
object references and native PC-relative references plus dynamic
relocations. Caller sites below use the address of the call instruction.

* At 0x1596002 the outer reader calls 0x151b190. Name length 11 at
  +168 replaces the earlier 4 in HSE1 index 120. The name
  `BugAlertAck` and keys `code_location`, `last_seen_before` identify
  an owned string and a timestamp in the [typed record](../RE-012-date-time-display-115/ack-record/)
  and [batch](../RE-012-date-time-display-115/ack-batch/) evidence.
  Both map and sequence calls reach 0x1596700 and 0x15961f0. The
  typed Rust probe agrees with the 303-byte lookahead, 100-byte growth
  method and 124-byte cleanup outside compiler fields. Its outer reader
  measures 608 against 676, and its record reader 2,588 against 2,643.
  Both mismatches remain in the report. A single-crate control with
  the same two fields emitted a 501-byte visitor with a direct growth
  call instead of the native indirect call. It retained 56 literal
  differences and 401 raw equal bytes. The library and binary split is
  also used by the original census harness.
* Calls at 0x1de8b2a and 0x27be83d select 0x22a83b0. Name length 5
  at +254 replaces the earlier 4 in HSE1 index 922. The table lists
  `order_sz` and `points`. The Range record reader at 0x1f88db0
  agrees at 2,139/2,381 raw and all literals. Both its map and sequence
  arms call 0x269d730 for size and 0x1e29610 for the points list.
  At the other literal match 0x4516320 the record reader measures 2,390
  bytes. The error helpers measure 207 in this build and 71 natively.
  The 1.0.154 reader-increment location is line 597 column 9 where
  the native descriptor gives 570 column 9.
* The points list reader calls 0x2685be0 at 0x1e296d1. Its 515-byte
  wrapper and 1,841-byte [Point record](../RE-002-node115-elf-json-struct-readers/)
  at 0x1e73300 match outside compiler fields. The Point table contains
  `o` and `p`. The second literal match at 0x38b0160 has a 1,903-byte
  record reader. Both secondary matches remain excluded.

The tags refer to the generic methods only. Application schemas are
probes. Record readers, including 0x1f88db0 and 0x1e73300, and all helper,
caller, error, allocator and unwind checks contribute no further credit.
Original HSE1 rows and their negative comparisons stay available.

## Offline replay

Use Rust 1.95.0, GNU c++filt and Python 3. The driver reads the library
fingerprints of the locked [Wave 3 matrix](../RE-002-node115-thinlto-wave3-census/w3_matrix/)
and extracts the pinned unsigned and nonzero quantity implementations
from the [typed trading harness](../RE-010-alt-trading-state-json-trackers-and-value/).
Serde 1.0.229, serde_json 1.0.154 and Chrono 0.4.38 retain their upstream
licenses. No captured executable runs. The linker hook copies compiler
objects for comparison and produces no executable.

```bash
set -eu
p=research/work-items/RE-002-node115-serde-ack-range
w=research/work-items/RE-002-node115-thinlto-wave3-census/w3_matrix
d="$(mktemp -d)"
CARGO_TARGET_DIR="$d/wave" RUSTFLAGS="-C save-temps" cargo +1.95.0 build \
    --release --locked --offline --target x86_64-unknown-linux-gnu --manifest-path "$w/Cargo.toml"
for copy in a1 a2; do
    python3 -B "$p/build.py" --wave-release "$d/wave/x86_64-unknown-linux-gnu/release" --out "$d/$copy"
    python3 -B "$p/rebuild.py" --objects "$d/$copy/objects"
done
diff -rq "$d/a1/objects" "$d/a2/objects"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

[Offline results](offline.log) use the existing locked Wave 3 libraries
and two separate compilation directories. The verifier changes every
literal individually, omits every relocation once and shifts each start
in both directions. It also changes each displacement to demonstrate
that a qualified comparison alone misses a changed destination.

