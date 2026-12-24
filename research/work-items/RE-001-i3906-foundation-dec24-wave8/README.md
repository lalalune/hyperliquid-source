# RE-001 / #3906: foundation lower half, wave 8

Seven functions of node #115 (SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`): the
MessagePack encoders behind two file writers of wave 7, and the timestamp counter of the base crate. Every rebuilt
function has the size of the whole FDE and equals it in all 4,793 bytes outside 93 operands (4,823 of 5,165 bytes
are raw-equal).

| Node function | Bytes | Raw-equal | Owner | What it is |
| --- | ---: | ---: | --- | --- |
| `0x1508f20` | 544 | 510 | first-party | Ignore record into a sequence of unknown length (serde_derive expansion) |
| `0x15095d0` | 592 | 558 | first-party | BugAlertAck record into a sequence of unknown length (serde_derive expansion) |
| `0x1599750` | 797 | 745 | rmp-serde | collect_seq over Vec<String> |
| `0x1599a70` | 839 | 811 | rmp-serde | serialize_struct |
| `0x1599dc0` | 931 | 880 | rmp-serde | serialize_newtype_struct for CritMsgIgnores |
| `0x159a170` | 931 | 880 | rmp-serde | serialize_newtype_struct for BugAlertAcks |
| `0x15064f0` | 531 | 439 | first-party | next unique millisecond timestamp, following the clock when over five minutes behind |

The four rmp-serde bodies are instances of the published crate and are tagged `vendored-crates`. The two record
serializers are serde_derive expansions of first-party types, as in `RE-002-i3929-p01-crit-msg-encoders`.

## The counter

`0x15064f0` takes the next value of a `LazyLock<AtomicU64>` that starts at the current UTC time in milliseconds
(initializer `0x150bf10`, `RE-002-node115-utc-millis-seed`). When the value plus 300,000 is still below the clock, the
counter moves to the clock and a new value is taken. The sum saturates. It is written with `overflowing_add` and a
`saturating_add` fallback; `checked_add` with the same fallback gives a function 4 bytes shorter.

## Why the encoders match here

`RE-002-i3929-p01-crit-msg-encoders` had the two newtype serializers one instruction off: the node passes the
dereferenced writer to `write_array_len`. LLVM does that only when it sees all callers of the helper in one codegen
unit. With nine units for the base crate and two more users of the file writer (one record each), the helper and all
its callers share a unit. The same build still gives the wave 7 writers.

## What is checked

- `verify.py --rebuild` builds twice with Cargo 1.95.0, offline, with an empty `CARGO_HOME`; `Cargo.lock` has no
  registry entry. Nothing is executed or linked.
- 76 of 93 operands are proven, among them the calls from the newtype serializers to all four record serializers and to
  `0x159a520`. Panic locations are compared without the checkout directory and crate version.
- 17 are not: `RawVecInner::do_reserve_and_handle` compiles to 127 bytes (142 in the node, which also passes the
  alignment) and `Utc::now` to 264 (261).
- `--self-test` flips one bit of every compared byte and changes operands, extents and digests.

The base sources other than `users.rs` and `stamp.rs` are those of wave 7, by path. Names are inferred. The unit count
is a build device. No component gate changes. `offline.log` is the output of `python3 -B verify.py --rebuild --self-test`.
