# RE-012-i3911-client-connect-replay: what does the #115 TCP client keep after a failed connect or an expired deadline?

- Component ID: `transport` (issue #3911)
- Target release and full SHA-256: Linux x86-64 node #115, `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source commit / reference commit: origin/main `fb4f397ddf`
- Claim status: observation (emulated run). The Rust connect path needed no change.
- Scope included:
  - `Client::connect` poll `0x5ab2680` (2,009 bytes), awaited from `0x59f7c3b` (RPC exchange) and `0x5a7fc1a`
    (queued sender). Earlier transport replays scripted this function and never ran it;
  - the connector it awaits, `Stream::connect` `0x5ab3b90` (2,038 bytes, tokio's connect inlined);
  - the future and timer drops `0x5a419f0`, `0x5a41f10`, `0x5a5be00`, `0x5a52490`, `0x5a423a0`, and the timeout error
    builder `0x5aa9050`.
- Excluded (scripted, with every call logged in order): socket creation `0x475b2e0`, registration `0x5cf24b0`, readiness
  `0x5cf22f0`, `getsockopt`, `close`, deregistration `0x4ee5320`, registration drop `0x5a518e0`, the `Stream`
  constructor `0x4784d00` and drop `0x5a50650`, the clock, the timer entry poll `0x5ce94c0`, allocation and formatting.
  Unwind paths and the cancelled future are not run.

  No byte window or progress gate changes.

## Question

Issue #3911 asks for timeout and reconnect behaviour against the target. Does a failed reconnect drop the existing
stream? Which wins when the socket is ready and the deadline has passed? What does each failure return?

## Observations

20 scripts in [vectors.tsv](vectors.tsv) execute 280 of 399 instructions of `0x5ab2680` and 289 of 428 of
`0x5ab3b90`. Addresses are ELF VAs.

1. **The old stream survives every failure.** Refusal, readiness error, deadline and the IPv6 rejection all leave the
   client's `Option<Stream>` untouched. Only success reaches the replacement at `0x5ab2c18`, which drops the old
   stream if the tag is not 2 and then installs the new one. The label is freed before that drop.
2. **The connector is polled before the timer**, on every poll. A connect that is ready, or refused, on the poll where
   the timer has fired returns its own result. A deadline of 0 seconds still makes one attempt and succeeds if the
   socket is ready at once.
3. **Expiry** returns `lu::timeout TcpClient connect {description}: deadline has elapsed`. The description is written
   as is, without quotes or escapes. The socket is deregistered and closed before the message is built, and the
   second clock read does not happen. Every other outcome reads the clock a second time.
4. **The address family is checked after the connection.** An IPv6 address, mapped or not, is dialled first. If the dial
   succeeds the socket is closed and the error is `ip not v4` (`0x5ab414d`). If it is refused, the refusal is returned.
5. **Socket errors keep their OS code.** `SO_ERROR` is read with `getsockopt(fd, SOL_SOCKET, SO_ERROR)`. Its
   value, a failing `getsockopt`, a readiness error, a registration error and a socket creation error are returned as
   `io::Error` without context.

## Implementation and comparison

`Client::connect` in `src/net-utils/src/tcp/client.rs` and `deadline::connect` already behave this way. The new test
`src/net-utils/src/tcp/client/connect_replay_115.rs` reads `vectors.tsv` and repeats 13 of the 20 rows on loopback
sockets, comparing the result text or errno and which stream the client keeps. Pending dials use a listener with a
full accept queue.

The other seven rows are listed in the test as `UNREACHED`. Four need an injected socket fault. Three need the timer
to have fired on the poll where the connector finishes; `deadline::tests::completion_wins_even_if_the_deadline_has_passed`
checks that order for the shared deadline. The row `[::1]` is repeated with a mapped address, as is `v6_mapped`.

The helpers `run`, `listener` and `refused` in `client/tests.rs` become `pub(super)`. The pins of that file and of
`client.rs` in RE-012-node115-tcp-client and RE-012-i3911-b-rpc-alert are refreshed.

## Reproduce

```sh
python3 -B research/work-items/RE-012-i3911-client-connect-replay/verify.py --self-test   # --write regenerates
CARGO_TARGET_DIR=work/target bash research/work-items/RE-012-i3911-client-connect-replay/mutations.sh
(cd src/net-utils && CARGO_TARGET_DIR=../../work/target cargo test --offline --all-features --lib connect_matches)
(cd research/work-items/RE-012-i3911-client-connect-replay && sha256sum -c MANIFEST.sha256)
```

Tools: Python 3 with capstone, rustc 1.95.0, offline caches only. The captured executable was not run.

## Results and limitations

- 8 of 8 byte-patch controls change the replay. 7 of 7 Rust mutations fail the test
  ([mutations.log](mutations.log)). Commands and tails are in [offline.log](offline.log).
- `verify.py` ends the tail jump `0x5a5be34` to the scripted registration drop like a return.
- The scripted boundaries fix the shapes of their results from the call sites. Their own behaviour (epoll
  registration, the timer wheel, traffic registry) is not tested here.
- `0x5ab2680` still has a different body size in the Rust rebuild, so this is not byte equivalence.
- Next question: the cancelled connect, through the future's drop, and the unwind paths.
