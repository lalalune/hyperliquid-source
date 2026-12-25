# RE-001 · Drop glue of the Slack alert futures (0x158c120, 0x1589ff0, 0x1589e80 and their second copies)

Foundation utilities, #3906. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual addresses.
Component: foundation. Claim status: six compiled matches, one type identified, no gate change.
Nothing is sent anywhere: the node is only read, and the harness is only compiled.

## Result

| FDEs | Bytes | Future dropped | Outside relocation fields |
| --- | ---: | --- | --- |
| `0x158c120`, `0x15ad750` | 393 each | the Slack alert sender | equal |
| `0x1589ff0`, `0x15aaf10` | 305 each | async `sleep_retry` around one request | equal |
| `0x1589e80`, `0x15aaca0` | 234 each | `lu::timeout` around one request | equal |

1,864 bytes in six functions, 1,612 raw-equal. Source: [harness/src/main.rs](harness/src/main.rs).

`0x1588cf0` (80 bytes) was registered by RE-001-i3906-lu-state-drop as a cleanup model of unknown type. It equals the
drop glue of a future that moves two Strings into the sender (`send` in the harness). That window is unchanged.

## What the sender does

- Its state holds the two argument Strings, a hyper client of 184 bytes, one String, the `serde_json::Value` payload
  (72 bytes, `preserve_order`), the serialized body and the retry future at `+0x1c0`. A drop in the waiting state
  releases the retry future, body, payload, String, client and arguments in that order.
- `sleep_retry` is named `slack alert` and gets the delays 1, 2, 4 and 8 seconds as an owned `Vec<f64>`.
  It has three waits: the first attempt (state 3), a sleep (4) and a repeated attempt (5). In states 4 and 5 it
  also owns the last error at `+0x80`.
- [verify.py](verify.py) re-derives the callers, state stores, name and delays from the target ([static.log](static.log)).

## Inferences and controls

[forms.py](forms.py) builds three forms ([forms.log](forms.log)).

- The node's tokio has `rt-multi-thread`. Without it `tokio::time::Sleep` has 96 bytes instead of 112 and none of the
  functions match.
- The delay lives across the sleep, both in `sleep_retry` (`+0x98`) and in the sleep future (`+0` and `+8`). The harness keeps it
  alive with a use after the wait. Without that use only the timeout glue matches. A borrow before the wait could have
  the same effect, so the original statement is unknown.
- Drop glue fixes the order, offsets and drop kind of what a future owns. It does not fix the statements of its body.
  The three poll functions `0x158cdc0` (9,378 bytes), `0x1585050` (2,360) and `0x15a6680` (8,235) stay unmatched.

## Stand-ins and limits

- `Client`, `Http` and `Tls` replace the hyper and TLS types. They have the target's sizes, and the client has one
  out-of-line drop: 15 bytes here, 201 bytes at `0x1589630`, which has its own hyper window. `Http` and `Tls` are
  created and borrowed before the client takes them, which leaves the two drop flags at `+0x391`.
- `Value` is the real type, but its drop glue has 481 bytes here and 529 at `0x158ab60`. The two `Arc::drop_slow` bodies and
  the tokio `Timer` drop also have other sizes than in the node. `records.json` lists every callee. The target
  functions behind them have their own windows.
- Names of functions and fields are inferences, apart from `lu::timeout` and `slack alert`, which the node spells out.

## Reproduce

Rust 1.95.0, Python 3 with Capstone 5, offline; every dependency is a vendored path. The captured node is only read.

```sh
P=research/work-items/RE-001-node115-foundation-slack-alert-futures
python3 -B $P/verify.py
python3 -B $P/rebuild.py                          # replay the stored bodies and five negative controls
python3 -B $P/rebuild.py --build work/saf-build   # new directory; rebuild and compare with the stored result
python3 -B $P/forms.py work/saf-forms             # new directory
```
