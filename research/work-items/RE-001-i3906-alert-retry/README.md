# RE-001 #3906 · Alert retries and cancellation

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

When does the alert sender replace the last error, what survives a
suspension, and what does the caller receive after five failures?
The [base implementation](../../../src/node115-base/src/alert_retry.rs)
takes a request callback. It builds with the existing `tokio-supervision`
feature. The caller retains responsibility for request preparation and I/O.

## Observations in both poll functions

| #115 location | Inlined poll | Standalone poll |
| --- | --- | --- |
| Start and extent | 0x158cdc0, 9,378 B | 0x15a6680, 8,235 B |
| Retry frame | rsp + 0x3a8 | rbx + 0x1f0 |
| Resume table | 0x467f18 | 0x4686a4 |
| First request call | 0x158decf | 0x15a7748 |
| Repeated request call | 0x158e38b | 0x15a81ff |
| Release old error, install replacement | 0x158e3de, 0x158e3e0 | 0x15a8239, 0x15a823b |
| Format string operand | 0x158e461 | 0x15a78b5 |
| Drop table | 0x467dbc | 0x4686f8 |

Each resume table has six signed offsets relative to its own start.
The byte at retry offset +0xa0 selects initial, completed, unwound,
first request pending, timer pending or repeated request pending,
in that order. Each pair of pending request states resumes at its
own call. The first call precedes iteration over the four doubles
at 0x4529e0 and 0x451f50. On failure the cursor advances eight bytes
per wait. A zero delay bypasses the timer. All four observed delays
are positive. Both timer paths use slots 0x64e13a0 and 0x64e0858.

The error at +0x80 survives the sleep and the next request. A repeated
failure drops the previous error before storing the new error at the
same offset. A repeated success releases it without another wait.
Cancellation in state 5 drops the request's live timeout before the
stored error. State 4 releases timer resources before that error.
State 3 has no earlier error. The six drop table destinations are at
+180, +211, +211, +40, +63 and +114 in each 305-byte retry destructor.

On exhaustion the three arguments in both copies point to the retry
name, the vector of delays and the last error. At 0x44c67f the lengths
of the literal pieces are 26, 17 and 10 bytes. The third piece is
` last err ` including both spaces. The [earlier request probe](../RE-001-node115-foundation-slack-alert-request/harness/src/slack_alert.rs)
adds a newline there. It compared the individual request, leaving the
enclosing retry message open. A newline would need both a length of
11 and a separate line feed. The base implementation emits the exact
60-byte formatting template in the compiler object. The paused-clock
test independently checks the rendered single-line error.

## Evidence

[Replay](replay.py) checks the linked operand targets, tables, key
instructions and formatting bytes. [Comparison output](comparison.json)
keeps caller and placed-body digests for the two poll sites and six
cleanup functions. [Compiler records](records.json) include unplaced
code, relocation symbols and addends, complete unwind fields, jump
table entries and the failed control.

The release build replaces the [future probe's](../RE-001-node115-foundation-slack-alert-futures/)
retry model with the unchanged base module. The previous client and
request stand-ins remain. The 234-byte timeout, 305-byte retry and
393-byte sender destructors each reproduce both #115 copies. All 1,864
bytes match after 66 four-byte PC-relative placements. All six frames
match the registry comparison. The comparison strips terminal LLVM
numeric suffixes from symbol names. It checks the six signed table
entries separately and applies no instruction or padding masks.
Object-only emission with the same source produces a 311-byte retry
destructor with two out-of-line error drops and different range, CFA
and LSDA. The saved ThinLTO objects from the final build match.

These six functions already have code comparisons. No new coverage or
gate credit is claimed. The two complete poll functions, all HTTP and
scheduler integration and the identities of stand-in types remain open.
The two retained delay locals model their observed lifetimes. The
binary does not establish the original Rust statements.

## Offline reproduction

Run from the repository root. The builds need Rust 1.95.0 and the #115
artifact. Only synthetic attempts run. Nothing connects to a service,
uses credentials or executes the captured binaries.

```sh
p=research/work-items/RE-001-i3906-alert-retry
bash "$p/build.sh"
python3 -B "$p/replay.py"
python3 -B tools/run_tests.py --only tests/test_foundation_alert_retry_115.py tests/test_foundation_slack_alert_futures_115.py tests/test_foundation_slack_alert_request_115.py tests/test_foundation_alert_frames_115.py
cargo +1.95.0 test --locked --offline -j4 --manifest-path src/node115-base/Cargo.toml
cargo +1.95.0 test --locked --offline -j4 --manifest-path src/node115-base/Cargo.toml --features tokio-supervision
```

[Clock tests](clock.rs) enable Tokio's test clock only in the probe.
[Base tests](../../../src/node115-base/tests/alert_retry.rs) cover lazy
start, cancellation during the first request and cancellation during a
wait. [Offline output](offline.log) includes the actual attempt times,
the final message, source hashes and validation results.
