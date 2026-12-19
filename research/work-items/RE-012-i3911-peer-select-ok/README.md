# RE-012-i3911-peer-select-ok: how #115 combines RPC exchanges to several peers (0x5862980)

- Component ID: `transport` (issue #3911)
- Target release and full SHA-256: Linux x86-64 node #115, `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source commit / reference commit: origin/main `a9b5a57ccc`
- Claim status: observation (replayed #115 bytes) and an implementation tested against it:
  `first_peer_response` in `src/net-utils/src/tcp/peer_response.rs` (feature `peer-response`) reproduces 14 of the
  17 rows in full. The other 3 rows use tags that `PeerReply` cannot represent.
- Scope included: `0x5862980..0x5862cda` (FDE, 858 B, 196 instructions), the only direct caller of the RPC exchange
  `0x59f73d0` (`call` at `0x58629db`; a byte scan of `.text` finds no other `call`/`jmp` to it).
  Excluded: the exchange (scripted here; see [RE-012-i3911-rpc-exchange-outcomes](../RE-012-i3911-rpc-exchange-outcomes/README.md)),
  the boxed-future drop `0x594bfe0` (lane i3926, [RE-008-i3926-rpc-request-5958ef0](../RE-008-i3926-rpc-request-5958ef0/README.md)),
  the unwind paths and the callers of `0x5862980`. No byte window and no progress gate.

## Question

[RE-012-i3911-peer-response-conversion](../RE-012-i3911-peer-response-conversion/README.md) left open how the
exchange is driven. What does its caller do with the exchange's outputs?

## Reproduce

```bash
python3 research/work-items/RE-012-i3911-peer-select-ok/verify.py --self-test
cargo +1.95.0 test --offline --locked --manifest-path src/net-utils/Cargo.toml --features peer-response --lib peer_response
bash research/work-items/RE-012-i3911-peer-select-ok/mutations.sh   # from the clone root
```

`verify.py` needs only the Python 3 standard library. It runs `tools/x86_115.py` on the pinned bytes, offline, and the
binary is never executed. The output is in [offline.log](offline.log).

## Evidence

**Identity.** The `Vec::remove` bounds panic at `0x5862c93` passes Location `0x64b1140`, which decodes to
`…/z_vendor/futures-util/src/future/select_ok.rs:59:37`. That is the `self.inner.remove(idx)` line of futures-util
`SelectOk::poll`, and the function is its monomorph for boxed exchange futures. Arguments: `rdi` is the output
(0x48 bytes) and `rsi` is `&mut Vec<Box<F>>` (8-byte elements). The exchange is polled with `rsi` = the element.

**Harness.** Only `0x5862980` runs as #115 code. The following are scripted, with their inputs recorded:
- the exchange `0x59f73d0` writes the case's next outcome for the polled future: Pending (tag `0x2f`), a response
  (tag `0x2e`, vector at `+8`), or an error tag with 0, 1 or 2 Strings at `+8`/`+0x20`;
- the box drop `0x594bfe0`;
- memmove (slot `0x64df568`, GLOB_DAT `memmove`);
- the sized free `0x635de30`;
- the remove panic `0x141e31e` (slot `0x64df6d8`), which no case reaches.

**Observations (17 cases, `vectors.tsv`).**
- An empty vector polls to Pending (`0x5862b31` writes `0x2f`). The constructor's emptiness assert is not in this
  function.
- Futures are polled in vector order. A Pending (`cmp r12d,0x2f` at `0x58629e6`) moves to the next future.
- A ready future is removed (memmove of the tail, `len - 1`) and its box dropped at once, before its output is used.
- Only tag `0x2e` is success (`0x5862a9b`). The output is tag `0x2e`, the response vector at `+8`, and the remaining
  futures at `+0x20`. The caller's vector is left empty (`{0, 8, 0}` at `0x5862b81..0x5862b90`).
- Every other tag is an error. If futures remain, the error is dropped (tags `0x13`/`0x20` free one String; tag
  `0x10` frees two, `+8` and `+0x20`; `0x11` and `0x14` free nothing), and the scan restarts from the first
  remaining future. Earlier pending futures are polled again (`pending_err_ok`: polls `0,1,0,2`).
- When the last future fails, the exchange output is copied unchanged as the result (`0x5862c51..0x5862c8b`).
  This is the last error, so `all_err_last_wins` returns `last`, and `first` was freed.
- So the exchange's Ready output is a `Result` whose `Ok` sits at tag `0x2e`, and `0x2f` is `Poll::Pending`. The
  "no value" outcomes `0x14`/`0x11` count as failures and let another peer answer.
- Coverage: 178 of 196 instructions executed; the rest are the panic and unwind paths.

Byte-patch controls (`--self-test`), each changing the observations:

| Control | Site | Cases changed |
| --- | --- | ---: |
| Pending test `0x2f` to `0x2e` | `0x58629e6` | 10 |
| success test `0x2e` to `0x2f` | `0x5862a9b` | 7 |
| `test rbp,rbp` to `xor rbp,rbp` (no restart after an error) | `0x5862aa5` | 10 |
| exhausted output tag `0x2f` to `0x2e` | `0x5862b31` | 4 |

## Implementation and comparison

`first_peer_response` (feature `peer-response`) returns `FirstPeerResponse`, an independently written future with
the replayed behaviour. #115 links futures-util's `SelectOk`. Using the vendored futures-util would need its `alloc`
feature, and so a change to `src/net-utils/Cargo.toml`, which `RE-012-node115-rw-observers` pins. That packet's
rebuild cannot currently be re-run on main: its `lz4-timing` probe locks serde_json 1.0.154 against net-utils'
`=1.0.152`. `Cargo.toml` and `Cargo.lock` are therefore unchanged. Unlike futures-util's `select_ok`, an empty list is
accepted and is pending, as `0x5862980` is when polled; the constructor's assert was not observed in #115.
`PeerReply::into_result` maps `Response` to `Ok` and every other output to `Err`.

The test `src/net-utils/src/tcp/peer_response/select_ok_115.rs` drives scripted futures through one poll; their
outputs pass through `into_result`. For 14 cases it compares the tag, poll order, drop order, the response's
future and length, the returned futures, the error text and, for Pending, the futures left. Not compared: `frees`, and
the 3 cases with tags `0x10`/`0x20`. [mutations.sh](mutations.sh) applies 10 mutations, all of which build and fail
the test ([mutations.log](mutations.log)):
- response as error, and `Unconverted` as success;
- reversed order, first future only, and `swap_remove`;
- no restart after an error, and the remaining futures dropped;
- three mutations of the vectors.

## Results and limitations

- 17 cases replayed. 4/4 controls change the observations.
- Rust reproduces 14/14 comparable rows. 10/10 mutations fail its test.
- Behavior evidence only. No byte window, extent status or progress gate changes.
- Inference, not established: the vector holds one exchange per asked validator, so hl-node asks several peers and
  takes the first verified response. Who builds the vector, and what it does with the remaining futures, is unknown.
- Next question: who calls `0x5862980` (through which future's poll) and how many validators it asks. With that,
  hl-node can call `first_peer_response` over `ask_peer` futures that use `convert_peer_payloads`.
- The conversion packet's pin of `peer_response.rs` was refreshed in the same commit. Its replay test and 16
  mutations were re-run, and `mutations.log` is unchanged.
