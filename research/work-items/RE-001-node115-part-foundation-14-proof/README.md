# RE-001 #3906 — when does an ignore file replace the active rules?

Foundation, part-foundation-14. Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Tested parent 8d937f7e7fdb51b859b17a612e625be1f04f3457 with the source changes in this commit.
Independent MIT Rust in src/node115-date-time-display/src/ack_codec.rs.

## Evidence

Change types: non-ui

Proof of change: The existing decode_ignore_file and CritMsgIgnores::matches
left the update decision to the caller. IgnoreTracker::refresh now implements
the post-poll metadata gate and the decode success and failure transitions.
The Rust probe uses real JSON and MessagePack parsing and checks the retained
rules through matches after a truncated update.

Runtime logs: offline.log contains selected instructions and raw bytes, full
body digests, direct branch counts, mutation and Rust probe results. Text VAs
map to file offsets by subtracting 4096. The four .eh_frame records use
PC-relative signed 32-bit starts at FDE+8 and 32-bit lengths. The replay
checks all 5,413 bytes for instruction coverage and all 200 direct jump
destinations for local instruction boundaries. This is a linear decode with
branch checks. It does not prove reachability of every instruction.

### Observations

* In [0x1549950,0x1549e18), rbx receives the tracker at 0x1549966.
  After the poll timestamp writes at +0x38, 0x1549b05 calls through
  0x64e0a10 (RELA addend 0x15027d0). Tag 1 dispatches cleanup and
  returns zero. The other route compares three returned words against
  +0x50/+0x54/+0x58 with setg, seta and ja in that order. The first
  unequal word decides. Equality on all three falls through to zero.
* The greater branch calls 0x15039e0 at 0x1549b79. The reader routes
  to 0x1504130 or 0x1574840. Comparing zero minus the first result word
  overflows only for signed minimum. That failure path references the
  FileModTimeTracker error template at 0x432625, replaces +0x48 and
  returns zero without writing the rules or modification timestamp.
* The jno path drops the old vector (40-byte entries with nested
  24-byte elements), copies the returned 24 bytes into +0x18,
  writes all three compared words, clears +0x48 and reaches AL=1
  on normal completion. The separate matcher 0x1507f10 uses signed
  date and unsigned time comparisons in the opposite direction for expiry.

### Interpretation and boundaries

The registered modified-time helper and RE-015-alert-tracker-init-115
layout support interpreting the three words as modification time and
the vector as ignore rules. A failed decode leaves the same newer
timestamp eligible on a later poll. The test uses synthetic packed words
to challenge signed ordering, then checks a one-nanosecond change and
a seconds rollover. The binary mutation replaces strict ja with jae in
memory only. Neither captured code nor any modified target is executed.

The wrapper accepts already-read bytes and optional metadata. It models
only decode errors in the error slot. Poll scheduling, actual filesystem
reads, logging, initialization, unwind and native error layout remain open.
No helper closure, binary identity, registration or gate is requested.
The exploratory tuple matcher build produced 0xaba bytes at -O and
0xe97 with overflow checks and inline threshold 135 versus target 0xbe7.
No masks or matched bytes claimed. Next investigate the pre-read cadence
and fallback at 0x1549aa4.

## Reproduce

Test results: From repo root with work/ available, run

```sh
p=research/work-items/RE-001-node115-part-foundation-14-proof
make doctor
make verify
cargo +1.95.0 test -j2 --offline --locked --manifest-path src/node115-date-time-display/Cargo.toml --target-dir work/t14
python3 "$p/replay.py" >work/replay14.log
diff -u "$p/offline.log" work/replay14.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Three Cargo integration tests cover display. The manifest has no external
dependencies and does not build the separate tracker units. replay.py
builds those from source with the daycount, calendar, parsing and timestamp
units, using src/node-runtime/Cargo.lock for Serde, serde_json, rmp-serde
and Chrono. The two offline probe runs agreed on stdout. The vendored
Chrono build warns about an unexpected bench cfg. No full suite or CI.
