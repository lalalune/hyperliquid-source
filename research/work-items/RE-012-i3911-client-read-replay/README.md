# RE-012 #3911: replay the #115 validator RPC exchange 0x59f73d0 and its inlined `Client` read path

- Component ID: `transport` (issue #3911: client read behavior, "timeout", "frame limits"; the
  `Client::read_response` path that the earlier packets name as unreplayed)
- Target release and full SHA-256: Linux x86-64 node #115, `artifacts/node/115/hl-node`, `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source commit: this lane's branch after `1cf1eaa415` (RE-012-i3911-client-write-replay). This packet
  imports the client-write packet's verify.py, and through it the writer and reader replays
  ([RE-012-i3911-frame-writer-replay](../RE-012-i3911-frame-writer-replay/README.md),
  [RE-012-i3911-frame-reader-replay](../RE-012-i3911-frame-reader-replay/README.md)).
- Claim status: observation for the interpreted #115 paths and the recorded boundary inputs; inferences listed below
- Scope included: the exchange poll `0x59f73d0..0x59f988b` (9,403 B, exact FDE) as far as its first consumer
  of the RPC result, the `Client::write` poll `0x5ab2e60` and frame writer it awaits, and the RPC frame
  reader `0x5ab4390`, all run as #115 code. `Client::read_response` has no standalone body in #115: it is
  inlined into this exchange (`0x59f7fe4..0x59f903f`), the only function that formats `TcpClient read {}`
  (template `0x443411`). The other five callers of `0x5ab4390` (`0x5a60a50`, `0x5a64aa0`, `0x5a6a640`,
  `0x5a77350`, `0x5a806f0`) read a `Stream` directly. The Rust side is `Client::request`, the connected
  half of `Client::rpc` in `src/net-utils/src/tcp/client.rs`.
- Scope excluded: byte identity (no registry window or extent status changes); the connect poll `0x5ab2680`
  (scripted; RE-012-node115-rpc-frame-read-poll-partial owns its rebuild); the request encoder `0x5861230`
  and response decoder `0x5860e10` (scripted; their packets are RE-012-node115-transport-encode-and-diag-twins
  and RE-012-node115-timed-decode); the consensus code after the client result (lock, clocked
  `Peer response`/`Peer timed out` records, error enum); real Tokio timers and sockets.

## Reproduce

```bash
python3 research/work-items/RE-012-i3911-client-read-replay/verify.py              # replay, compare with vectors.tsv/records.json
python3 research/work-items/RE-012-i3911-client-read-replay/verify.py --self-test  # plus the 6 byte-patch controls
CARGO_HOME=$PWD/work/cargo-empty CARGO_TARGET_DIR=work/target cargo +1.95.0 test --offline --locked \
  --manifest-path src/net-utils/Cargo.toml --features tcp-client --lib read_replay_115
bash research/work-items/RE-012-i3911-client-read-replay/mutations.sh                # vector and client.rs mutations
```

The run is static and offline; the binary is never executed. `offline.log` holds the replay output, the
test under three feature sets, the vector mutations and the reconstruction mutations.

## Evidence

### Harness

The exchange is polled as `0x59f73d0(rdi = out, rsi = &future, rdx = cx)`; `r13 = *rsi` (`0x59f7427`).
Inputs in the initial state (byte `+0x29f8` = 0, jump table `0x9386d8`):
- `+0x00` the node pointer. Its `+0x10` points to the peer table: `0x4f13690` gets `rdi = table + 0x140` and the
  lock-site label `make_rpc_request_get_node_ip` (`0x93b853`, 28 bytes). `+0x20..+0x34` is the node's own 20-byte address.
- `+0x08..+0x30` the 40-byte request, passed by reference to the encoder.
- `+0x29d0..+0x29e4` the validator address.

The client is built inside the future at `+0x1d10`: tag 2 (None) at `0x59f7bac`; the description
`format!("{} -> {}: rpc", own, validator)` (template `0x44065e`) is stored at `+0x1da8` (client `+0x98`). The address
is `SocketAddrV4(ip, 4004)`: `movw $0xfa4, 0x1cf6(%r13)` at `0x59f7ad3`, stored at client `+0xb0`.

Run as #115 code: `0x59f73d0`; `0x5ab2e60` with the writer functions of the client-write packet; `0x5ab4390` with
the reader functions of the reader packet. Scripted, with inputs recorded:
- the node-IP lookup `0x4f13690`, which returns `(ip << 8) | 1` or 0;
- the connect poll `0x5ab2680`. On success it installs the stream in the client: tag 0, the read and write
  traffic records, and the port taken from the client address;
- the encoder `0x5861230`, which returns the 4-byte body `req!`; the decoder `0x5860e10`, which returns tag
  `0x12` (Ok, 3 marker words) or a non-`0x12` tag that goes to `0x5ab25f0` (scripted error);
- the socket `poll_write` / `poll_read`, the clock, `from_secs_f64`, the timer entry poll
  `0x5ce94c0` (each poll identified by its entry: exchange `+0x1bc8`, read deadline `+0x22d8`, write
  deadline `+0x1e18 + 0x710`, otherwise a chunk timer), `fmt::format`, the log sink `0x150b310`
  and the destructors `0x5a5b2e0`, `0x5a45960`, `0x5a41550`, `0x5a50650`, `0x5a3a2c0`, `0x5a3fbc0`.

The address arguments use formatter `0x581f7a0` (`0x581fe40` in the unknown-validator message). They are
rendered as the placeholder `H160(<hex>)`, which is not #115 text. A run ends at:
- Pending (state byte 3);
- `0x1456ae0` (anyhow Display of the client error);
- slot `0x64ebb80` → `0x4fae2f0` (the decoded response);
- slot `0x64ebf90` → `0x5aa86a0` (an exchange-level error);
- `0x5a411d0`, on the exchange-deadline path only.

### Observations (17 cases)

| Case group | #115 result | Stream after |
| --- | --- | --- |
| unknown validator | `BUG: unknown validator: {}` (template `0x43f6a7`), error tag `0x20`; no connect | never created |
| connect error | the connect error; no encode, no write | None, no drop call |
| ok, ok after Pending connect, split read, empty body, LZ4 body | decoder gets the frame body, limit 40,000,000, mode 1 and the client description; result passed on | kept until the exchange drops its local client (`0x5a50650`) |
| write I/O error, write deadline | the `Client::write` error (`lu::timeout TcpClient write <desc>: deadline has elapsed`) | dropped (`0x5b26b00`, tag 2) |
| read I/O error, EOF, over limit, decode error | the reader or decoder error; over limit also logs `tcp read bytes over limit @@ [desc: ...] @ [len: 40000001] @ [max_len: 40000000]` through `0x150b310` | dropped, tag 2 at `0x59f8762` |
| read deadline (before and after progress, and with every timer fired) | `lu::timeout TcpClient read <desc>: deadline has elapsed` | dropped |
| exchange deadline during the read | the exchange's own 3.0 s timeout (`bpl = 0x2f`) wins | inside the dropped future |

Binary-backed facts:

- **Order.** The node IP is looked up before the description is formatted. `connect(2.0)` (`0x59f7c13`) runs first.
  The request is encoded only after the connection exists (`0x59f7e11`, blocking flag 0, the
  description as error context). Then come `Client::write` with 2.0 s (`0x59f7c9c`) and the read.
- **Read constants.** Limit `0x2625a00` = 40,000,000 (`0x59f7feb`) and deadline 6.0 s, loaded from
  `0x458e08` at `0x59f8026`. The value stored at `+0x1e00` (`0x59f7ff6`) is only used on resume. The decode mode
  is 1 (`mov cl, 1` at `0x59f8024`). The reader future takes time_header 0, the description, and the limit.
- **Deadlines.** On a Pending read, the reader's chunk timer is polled before the 6.0 s read deadline,
  and both before the exchange's 3.0 s deadline (`timers: chunk, read, exchange`). An expired read
  deadline completes the read with `lu::timeout TcpClient read <desc>` before the exchange deadline is polled.
- **Invalidation.** Every read-side error (I/O, EOF, over limit, read deadline, decode error) drops the
  stream through `0x5b26b00` and stores tag 2 at `0x59f8762`. This is the same as the write-side errors
  inside `0x5ab2e60`. A connect error leaves the None tag without a drop call.
- **Disconnected read.** The `cmp dword [client], 2` check at `0x59f808f` and the message `TcpClient not
  connected` (`0x93c582`, `(ptr, 23 << 1 | 1)`) are present. They are not reachable after a successful connect, and this replay does not execute them.
- Coverage: `0x59f73d0` 885/1,633 instructions, `0x5ab4390` 468/1,109, `0x5ab2e60` 339/588. The exchange listing
  uses capstone because `lock cmpxchg` (`0x59f8a8a`) is outside the interpreter's decoder. Those forms lie on the
  consensus paths after the terminal boundaries.

Byte-patch controls (`verify.py --self-test`), each changing at least one case:

| Control | Site | Cases changed |
| --- | --- | ---: |
| read limit 40,000,000 to 40,000,001 | `0x59f7feb` | 7 |
| read deadline load 6.0 (`0x458e08`) to 3.0 (`0x459608`) | `0x59f8026` | 13 |
| decode mode `mov cl,1` to 0 | `0x59f8024` | 6 |
| read invalidation tag store 2 to 0 | `0x59f8762` | 7 |
| read deadline `je` to `jmp` (fires while Pending) | `0x59f855a` | 5 |
| connect seconds 2.0 to 3.0 | `0x59f7c13` | 16 |

### Rust comparison (`src/net-utils/src/tcp/client/read_replay_115.rs`)

`Client::rpc` is now `connect(2.0)` followed by the new private `Client::request(encode, alert, decode)`:
`write(&encode()?, 2.0)` then `read_response_with_alert(40_000_000, 6.0, alert, decode)`. `rpc` passes
`ignore_alert` and a body-only decoder, as before. The read items and `request` are expanded through the
`socket_impl!` macro with a new `read:` arm (`S: AsyncRead + AsyncWrite + Unpin` in test builds;
other builds unchanged and non-generic).

The test replays the 13 rows that connect at once and do not end on the exchange's 3.0 s deadline.
The other 4 belong to the consensus caller. The test uses a paused current-thread runtime with one
`AsyncRead + AsyncWrite` stub fed the same per-poll script. Elapse markers advance the clock:
- `R` advances 6.001 s;
- `W` advances 2.001 s;
- `T` advances 61 s.

It compares:
- the Pending/Ready sequence;
- the lengths offered to `poll_write`/`poll_read`;
- both requested-byte counters;
- the result;
- the accepted bytes;
- the decoder's inputs (body, limit, mode, description);
- the log lines;
- the LZ4 counters;
- whether `client.stream` is None afterwards.

All 13 rows match under `--all-features`, `--features tcp-client` and `--features tcp-client,channels`. The whole
`net-utils` suite passes under the same three feature sets (279, 209 and 222 tests), and `cargo build --release --all-features` succeeds.

### Controls (`offline.log`)

- Vector mutations, each failing the test: decode limit, invalidation flag, read requested bytes, log text.
- Reconstruction mutations of `client.rs`, each failing the test (file restored):
  - write seconds 3.0;
  - read limit 40,000,001;
  - read seconds 7.0;
  - removing the read-side `self.stream = None`;
  - decode mode false;
  - the label `TcpClient Read`;
  - a timed header.

## Inferences and unknowns

- `0x4f13690` is taken to be the node-IP lookup from its lock-site label and from the `(found, ip)` return
  shape consumed at `0x59f7ab9..0x59f7ad3`. Its table layout is not modelled.
- The roles of the scripted destructors come from their call sites, not from their bodies.
- **Log line.** `0x5ab4390` sends its over-limit line to the node's log sink `0x150b310` (`net_utils/src/tcp/read.rs:35:13`).
  `Client::rpc` still passes `ignore_alert`, so the log line is dropped in the Rust exchange. The test
  checks the line through `Client::request`. Wiring the node-wide sink belongs to the hl-node integration.
- **Connection lifetime.** The exchange creates its `Client` per request and drops it, together with the stream, when it ends
  (`0x5a50650` on `+0x1d10`). Rust `Client::rpc` leaves the connection open for its caller.

## Results and limitations

- 17 cases replayed on #115; 13/13 comparable rows match `Client::request`. All 6 byte-patch controls change
  the observations.
- This is behavior evidence only. No byte window, extent status or progress gate changes.
- Next questions:
  - the exchange-level outcomes after the client: the error enum (`0x20`, `0x2e`, `0x2f`) and the clocked
    `Peer response`/`Peer timed out` records. They need `lock cmpxchg` in the interpreter or a scripted lock.
  - the second `Client::write` caller `0x5a646f9`, for the `+0xaf9` resume states.
