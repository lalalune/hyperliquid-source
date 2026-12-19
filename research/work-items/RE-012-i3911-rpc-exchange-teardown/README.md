# RE-012-i3911-rpc-exchange-teardown: does the #115 RPC exchange keep its connection?

- Component ID: `transport` (issue #3911)
- Target release and full SHA-256: Linux x86-64 node #115, `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source commit / reference commit: origin/main `8eca1a963a` plus this change
- Claim status: observation (replayed #115 bytes and listed instructions); the Rust change is implemented
  and tested against the replay vectors
- Scope included: the client teardown of the validator RPC exchange `0x59f73d0` after the client result,
  for the 17 cases of [RE-012-i3911-client-read-replay](../RE-012-i3911-client-read-replay/README.md);
  the over-limit log line. Excluded: what the consensus caller does with the exchange-level error
  (`0x20`/`0x2e`/`0x2f`, `Peer response`/`Peer timed out`), the `0x150b310` sink itself, and the
  exchange future's own drop glue on the caller's 3.0 s deadline.

## Question

The client-read replay left two differences between #115 and Rust `Client::rpc`: #115 sends the frame
reader's over-limit line to `0x150b310` while `rpc` discarded it, and `rpc` kept the connection open for
its caller. Does every completed #115 exchange really close the connection, and on which paths?

## Reproduce

```bash
python3 research/work-items/RE-012-i3911-rpc-exchange-teardown/verify.py --self-test
CARGO_HOME=$PWD/work/cargo-empty CARGO_TARGET_DIR=work/target cargo +1.95.0 test --offline --locked \
  --manifest-path src/net-utils/Cargo.toml --features tcp-client --lib tcp::client
bash research/work-items/RE-012-i3911-rpc-exchange-teardown/mutations.sh
```

Python 3 with capstone, Rust 1.95.0, offline. `verify.py` interprets the pinned bytes with
`tools/x86_115.py`; the binary is never executed. [offline.log](offline.log) holds the outputs.

## Evidence

### Static listing (`llvm-objdump -d`, ELF virtual addresses)

The future builds the client at `+0x1d10`: tag 2 (None) at `0x59f7bac`, description at `+0x1da8`
(capacity), `+0x1db0` (pointer). The teardown is

```
59f8836  cmpl  $0x2, 0x1d10(%r13)
59f883e  je    0x59f884c
59f8840  leaq  0x1d10(%r13), %rdi
59f8847  callq 0x5a50650            ; drop Option<Stream>
59f884c  movq  0x1da8(%r13), %rsi   ; description capacity
59f8853  testq %rsi, %rsi
59f8856  je    0x59f8867
59f8858  movq  0x1db0(%r13), %rdi
59f8861  callq *0xae6c39(%rip)      ; 0x64df4a0, sized free 0x635de30
```

It is reached by every outcome once the client exists:
- connect error: `0x59f7c58 jne 0x59f7f81`, then `0x59f7f8b jmp 0x59f8781`;
- write error: `0x59f7f7c` falls into `0x59f7f81`;
- read and decode result: `0x59f903f jmp 0x59f871a`, then `0x59f8769..0x59f8799`.

On an error the exchange first formats it (`0x1456ae0` at `0x59f8806`) and drops it through its vtable
(`0x59f8834`), then runs the teardown and reports exchange error `0x20` through slot `0x64ebf90`
(`0x59f891e`). A success runs the teardown before the response slot `0x64ebb80` (`0x59f89ca`).

### Replay

`verify.py` reuses the client-read harness and scripts two more boundaries: the Display call returns Ok
with an empty message, and the error's vtable drop is a placeholder entry. It records calls to
`0x5a50650` with the tag they see and the free of the description pointer.

| Cases | Teardown run | Stream drop (`0x5a50650`) | Description freed |
| --- | ---: | --- | ---: |
| 5 successes (`ok`, after Pending connect, split read, empty body, LZ4 body) | yes | yes, tag 0 | 101 bytes |
| connect error | yes | no, tag still 2 | 101 bytes |
| write error, write deadline, read I/O error, EOF, over limit, decode error, 3 read deadlines | yes | no, the client already stored tag 2 | 101 bytes |
| unknown validator | no client is created | — | — |
| exchange deadline in read | ends in the caller's drop `0x5a411d0` | — | — |

15 of 17 cases complete the exchange; all 15 run `0x59f8836..0x59f8861`. A connected stream is never
left behind. The over-limit case also sends
`tcp read bytes over limit @@ [desc: "<desc>"] @ [len: 40000001] @ [max_len: 40000000]` to `0x150b310`.

Byte-patch controls (`--self-test`), each changing the observations:

| Control | Site | Cases changed |
| --- | --- | ---: |
| `je` to `jmp`: never drop the stream | `0x59f883e` | 5 |
| `je` to `jmp`: never free the description | `0x59f8856` | 15 |
| read error leaves tag 0 instead of 2 | `0x59f8762` | 7 |

The third control shows that the teardown would close a stream that a read error left behind.

## Implementation and comparison

[`Client::exchange`](../../../src/net-utils/src/tcp/client.rs) replaces `Client::rpc`. It takes the
address, the description, the encoder, the alert sink and the decoder (body, limit, mode, description).
It builds its own client, connects within 2.0 s, runs the replayed `Client::request` and drops the
client when it returns. A connect error returns before encoding. The sink receives the over-limit line;
#115 routes it to `0x150b310`, which remains the caller's choice here.

`exchange_matches_the_115_teardown_replay` in [tests.rs](../../../src/net-utils/src/tcp/client/tests.rs)
reads [vectors.tsv](vectors.tsv). It checks the teardown columns of all 15 completed rows. It runs the
five rows with a loopback counterpart (connect error, ok, EOF, over limit, decode error) through
`Client::exchange` with the replayed description. The result, displayed text and log lines must equal
the vector, and the peer must read end of stream once the exchange returns. The other completed rows
(scripted I/O errors and deadlines) are already replayed through `Client::request` by `read_replay_115`.

[mutations.sh](mutations.sh): 4 vector mutations and 3 `client.rs` mutations (keep the connection,
discard the alert, encode before connecting) each fail the test.

### Test runs before the rebase

On `8eca1a963a` the net-utils library tests did not compile: `src/net-utils/src/tcp.rs:868`
passed `([127, 0, 0, 1], 0)` to `std::net::TcpListener::bind` (E0277, from `ad3c1e91b7`). The
first part of [offline.log](offline.log) used a local, uncommitted one-line fix. Main repaired it
in `fa9bd15de2`. The final part of the log is the rebased tree without local fixes.

### Earlier probes after the client.rs changes

PR #12110 re-pinned `client.rs` and `tests.rs` in two packet manifests without re-running their builds.
Checked on `8eca1a963a`:
- [RE-012-node115-tcp-client](../RE-012-node115-tcp-client/README.md) pins only `tests.rs`, which is
  `cfg(test)` and is not part of its release probe. Its `check.py` describes the original client
  (`client-before-deadlines.txt`); with the current client it stops at `6client12disconnected selected
  0 symbols` before and after #12110 alike. The recorded prior-tree recipe in
  [RE-012-node115-client-deadlines](../RE-012-node115-client-deadlines/README.md) no longer compiles
  because `ip-semaphore-before-utc.txt` predates the current `rw_lock.rs` (E0308). Not re-run.
- [RE-012-i3911-b-rpc-alert](../RE-012-i3911-b-rpc-alert/README.md) cannot build `--locked` on main
  since net-utils pins `serde_json =1.0.152` (`f7273efdcd`) and the packet patches 1.0.154. With a
  temporary patch to `src/global-constants/vendor/serde_json-1.0.152` and an offline lockfile,
  `rebuild.sh` was run four times. The client source never changed its outputs (`records.json`,
  `rebuilt.hex`, `edges.tsv`):

  | Tree | Client files | SHA-256 of the three outputs |
  | --- | --- | --- |
  | `4c2f04470f` | before #12110 | `1c79e12d…`, `d2bf6d6c…`, `f5223dab…` |
  | `4c2f04470f` | #12110 | `1c79e12d…`, `d2bf6d6c…`, `f5223dab…` |
  | `8eca1a963a` | #12110 (main) | `25d9ac4f…`, `528b0cee…`, `88035ffa…` |
  | `8eca1a963a` | this change | `25d9ac4f…`, `528b0cee…`, `88035ffa…` |

  Other net-utils changes on main move the link layout. Every output differs from `after-recv.sha256`
  only in link addresses and the dispatch-table and body hashes that depend on them. All body lengths
  and fields other than addresses are unchanged. The substitution was not committed.

## Results and limitations

- 17 cases replayed, 15 run the teardown, 3/3 byte-patch controls change the observations.
- Rust: 5 rows replayed end to end through `Client::exchange`, 15 teardown rows checked, 7 mutations fail.
- On the rebased tree the default net-utils suite passes. With `--all-features` (debug and release)
  two tests outside the client fail:
  `rw_lock::minute::tests::reset_before_first_increment_and_saturate_within_bucket` and
  `promotion_preserves_each_live_owner_and_refunds_failed_requests` (tests/ip_registry_promotion.rs).
  Before the rebase both failed in the same way with main's client files; see [offline.log](offline.log).
- Behavior evidence only. No byte window, extent status or progress gate changes.
- Not covered: Rust has no counterpart of the description free; the connect deadline is not observable
  on loopback (the client-read replay's `connect_seconds` control pins 2.0 on the #115 side).
- Next question: the consensus outcomes after the exchange (error tag `0x20`/`0x2e`/`0x2f`, the
  clocked `Peer response`/`Peer timed out` records), which need the `lock cmpxchg` at `0x59f8a8a`.
