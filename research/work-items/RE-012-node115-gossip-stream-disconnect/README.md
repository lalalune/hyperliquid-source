# RE-012 — What gets recorded before the gossip stream releases its claim?

Component `node-runtime`. The only target is Linux x86-64 node #115
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base commit `043140db1f03cf49f10d462436a5f385ad28abb3`.
Hexadecimal VAs below refer to that ELF with exclusive upper bounds.

## Evidence

Change types: non-ui

Proof of change: [the connection log](../../../src/node-runtime/src/gossip_rpc/child/verification.rs)
now records decoded greetings and runs the send loop with the listener's
first-success callback. It writes the terminal reason, check count and
original start time before returning. The [offline registry](../../../src/node-runtime/src/connections.rs)
can release a particular stream by its admission time. Earlier IP-only
callers still remove the last stream. [The regression](../../../src/node-runtime/tests/gossip_disconnect.rs)
checks day rotation, proper escaping, a maximum count and expiry of the
surviving connection when the older one ends first.

Test results and runtime logs: [validation.txt](validation.txt) includes
the Rust suites, focused Python tests, offline comparison, negative
results and catalogue checks. [The input schedules](cases.tsv) use
synthetic addresses, UTC times and reasons. [The outputs](lines.jsonl)
are exact line bytes. The comparison has no sockets, private state,
chain actions, captured execution or external traffic. It uses a
Tokio duplex buffer and virtual timers. No hosted CI result is claimed.

## Target trace

The [send-loop evidence](../RE-012-node115-receive-select/) ends at
the disconnect call. [The first check](../RE-012-node115-gossip-child-verified/)
shares the writer and retains a separate per-stream count. [The verifier](../RE-012-node115-gossip-verify-peer/)
reconstructs the two awaited operations. [Records](records.json) bind
the two listener slices, callees, dispatch slots, counts of visited
instruction sites and static controls to the input digest.

| Observation | First listener | Second listener |
| --- | --- | --- |
| Decoded peer and two flag stores | 2acd7b5 | 2ad16b4 |
| Greeting report | 2acd866 | 2ad1760 |
| Reset count and sample start time | 2acf3c7 | 2ad3394 |
| Format verification failure | 2ad05a4 | 2ad45bd |
| Acquire logger after either failure | 2ad05f5 | 2ad4605 |
| Report disconnect | 2ad0683 | 2ad4690 |
| Unlock logger | 2ad068c | 2ad4699 |
| Release nonempty claim | 2ad06c2 | 2ad46cf |

* Both callers construct the first record before reading the role for
  verification. The second listener also does this before the quorum
  test. The payload at 2d4d0b0 has the label from 454700, four IP
  octets and the byte from +2206. This is the same byte that governs
  the ABCI state request at 2ad1793. The adjacent group byte does
  not enter the record. 25f6ee0 writes an outer timestamp and a
  nested array containing the label, tagged IP and JSON boolean.
* A call to 64e0990 stores twelve bytes at +126c as the loop starts.
  A verification error uses the prefix at 44900c and Display slot
  64e6e88. A write failure reaches the join with its own reason.
  The terminal record's arguments are the owned reason at +0, label
  at +18, count at +28, four IP bytes at +30 and start time at +34.
  2d4e730 obtains a fresh timestamp through the same UTC slot
  while the writer lock is held. The two timestamps can fall in
  different hours. Only the fresh timestamp selects the output file.
* The record at 25f4170 includes the new timestamp at +0. The nested
  array uses label +28, IP +40, escaped reason +18, unsigned decimal
  +38 and start time +44, in that order. 26a71c0 emits the object key
  at 5f3ede and calls 25bd380. 25bf330 handles escaping with the
  tables reached through 64e13d8 and 64e13e0. The line goes to
  14c37f0 after the newline at 25f44e6. For a nonzero allocation the
  error string is freed at 2d4e92c before the caller unlocks.
* The optional pair at +1200 is examined only after unlocking. For
  the selected nonempty case, slot 64e7290 calls 4fb52e0 with
  the retained owner and IPv4 key. The final decrement here releases
  the owner reference. The synthetic owner always retains another
  reference. The listener timer is released later. Admission time
  identifies an offline timer, separate from both UTC log timestamps.
  Streams admitted at identical Instants have indistinguishable age.

## Offline comparison

From the root with the locked dependencies cached, use two fresh outputs.
The driver uses the previous packet's comparison manifest and lock,
which enable the actual transport send loop and Tokio.

```bash
set -eu
p=research/work-items/RE-012-node115-gossip-stream-disconnect
d=work/runtime-gossip-115
for name in stream-a stream-b; do bash "$p/build.sh" "$name"; done
python3 -B "$p/verify.py" "$d"/stream-{a,b}
cargo +1.95.0 test --offline --locked --manifest-path src/node-runtime/Cargo.toml --test gossip_disconnect
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

[disconnect.py](disconnect.py) extends the earlier listener evaluator.
It enters after decoding, at count reset and at the join with a
formatted error. It follows both sets of call sites, the writer,
escaping, decimal and IPv4 code, and the claim release. It substitutes
uncontended atomics, successful allocations, a timestamp formatter
with checked pointer depth and explicit supplied UTC pairs, unchanged
rotation bucket and a line sink. The ordinary first-success route
uses the earlier poll stub. Unknowns include contention, cancellation,
unwind, failed I/O, and earlier caller dispatch. The optional token is
supplied for the release experiment in each listener, without assuming
both production constructors always supply one.

[The driver](driver.rs) calls the reconstructed greeting reporter with
decoded input. Eight cases stop there. For eight more it runs the
actual transport selector with both write policies, two successful
checks and a failed third dial on the second stage. The rest supply
send-loop outcomes at the same boundary, including u64 extremes,
all ASCII controls, UTF-8, quotes, backslashes and vector growth.
Each input contains IP, flags, start UTC, report UTC, count and
hexadecimal reason. Flags 1 and 2 control the greeting, 4 stops after
the greeting, 8 selects the real loop, and 16 leaves another claim.
The tests call the explicit disconnect method after the log returns.
The synchronous listener has no mandatory log or executor, and the
standalone transport still takes the verifier as a callback.

Both listener traces and both Rust builds agree on 368 cases,
1,070 lines and 134,649 bytes. All 27 changes below digest checking
alter the result or violate a checked constraint. The JSON escape
helper in this build is 488 bytes versus 552 in the target. The
comparison retains both raw bodies with no masking. No duplicate
dependency credit, new matched window or gate change is claimed.

