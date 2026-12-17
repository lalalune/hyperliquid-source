# RE-012 #3921 | User positions in the Info API snapshot handler

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `063072f73f03bb0cc5588e78754928db7c6f9a79`. Independent MIT Rust in
`src/info-api`. The [earlier grouped writer](../README.md) established the
object layout but was outside this HTTP handler.

## Evidence

The handler always returned an empty array, including for a snapshot
with 100.0315 open notional. The snapshot now accepts ordered, resolved
positions alongside each owner's summary. The handler emits them between
`withdrawable` and `time`. A missing summary still selects the empty account.
No position value can be inferred from the account's total notional alone.

[check.py](check.py) reads the pinned ELF using section-relative offsets,
actual unwind ranges and relative relocation addends. [target.log](target.log)
contains the selected bytes and ten rejected bit flips. No masks.

* The [request map](../../../RE-001-node115-integration-20261217/info-query-links/routes.tsv)
  joins request index 7 to result tag 10 at 0x29757ab. The response switch
  at 0x2f00c42 subtracts two. Slot 8 at 0x6425b8 leads to 0x2f0129e.
  Calls at 0x2f012ed and 0x2efa1d1 reach 0x2f13fb0.
* 0x2f1409c calls 0x2f15e40 for `assetPositions`. Its tail at 0x2f15e54
  reaches the vector writer at 0x2ec8ab0. A zero length at +16 skips the
  first row. The loop advances 144 bytes and preserves order. The wrapper
  at 0x2ee20a0 uses the six-byte `oneWay` slice at 0x64612b0 and reaches
  0x2f06b30 via 0x2ec9e60. The earlier size test at 0x2c7fd9d returns tag
  2 for a flat position. Scaling a nonzero signed size by the supported
  decimal factors cannot make it zero. The snapshot checks this after
  projection.
* The cross branch at 0x2f061c2 skips the isolated `rawUsd` field.
  The calls at 0x2f06c05 and 0x2f06cbd share 0x2ec4170. Absent prices
  take the literal `null` store at 0x2ec424c. Present values, including
  zero, use the quoted decimal path at 0x2edf980. The unsigned byte at
  +136 precedes the three funding fields on the wire. The tests use
  `project_position_values` and `RowInput::values` for the principal
  amounts. The handler uses the existing leverage and decimal writers.

## Reproduction and limits

From the repository root with Rust 1.95.0 and Python 3. The tests call
the in-memory handler. No socket, captured process or account data is used.

```bash
p=research/work-items/RE-012-position-integer-115/position-json/snapshot-handler
python3 -B "$p/check.py" | diff - "$p/target.log"
d=$(mktemp -d work/positions.XXXXXX)
CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=0 cargo +1.95.0 test --offline --locked \
    --manifest-path src/info-api/Cargo.toml --target-dir "$d" -j2
```

[Offline output](offline.log) records the original empty reply, two
failures after exposing the snapshot fields alone, 95 passing tests with
the handler wired, and five rejected source mutations. To repeat the two
failures keep the snapshot types, map and initialization and restore only
the original `Some(st)` formatter. Use separate target directories. An
early shared directory reused the earlier test executable.

The input boundary is resolved, finite amounts with a preformatted
isolated balance. Owner indexing is local to this snapshot API. Native
account discovery, DEX resolution, missing margin-summary fields,
subaccount replies and the independent hl-node path are outside this
change. No gate or byte-credit claim.
