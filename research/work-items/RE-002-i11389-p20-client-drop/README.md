# RE-002 · node #115 drop glue of net_utils::tcp::client::Client (issue 11389, part p20)

Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Nothing from the node is executed.

Status: **one new window, relocation-qualified match** (every byte outside the recorded relocation fields is equal).

| #115 FDE | bytes | raw equal | equal outside relocation fields | only callers |
| --- | ---: | ---: | --- | --- |
| `0x5954270..0x595436d` | 253 | 200 | 181/181 (18 fields) | `0x5959393` (call), `0x5959285` (tail jump) |

The function is `core::ptr::drop_in_place::<net_utils::tcp::client::Client>`: compiler drop glue for a first-party
type, so it is registered under component `transport` with dependency tag `rust-core`, the same tags as the
Traffic / Compression drops it calls (`RE-002-node115-tokio-optional-stream-link`). The part list had it labelled with
the nearest compared name (an IndexMap drop); its bytes are this drop.

## Observations (from #115 bytes, in offline.log)

- The body tests the `Option<Stream>` niche (`cmp dword [rdi], 2`), then drops the stream fields in order:
  `PollEvented::drop` (`0x4ee5320`), `close` of the socket fd through the import slot `0x64dfe78` unless it is -1,
  `Registration` (`0x5955940`), two `Traffic` (`0x5956560`) and two `Compression` (`0x5953da0`) drops, and finally
  frees the `description` String at `+0x98/+0xa0` with `_rjem_sdallocx` (GOT `0x64df4a0`).
- The census prints where every relocation field of #115 points and the window registered there: all direct calls land
  on windows whose ids name the same callee as the probe symbol; the GOT slots hold `_rjem_sdallocx` and
  `panic_in_cleanup`; `close` and `_Unwind_Resume` are imports with no window.

## Source and build

[client.rs](client.rs) holds one root, `drop_in_place::<Client>`, the same probe form as `option.rs` of
`RE-002-node115-tokio-optional-stream-link`. It is compiled (rustc 1.95.0, opt-level 3, overflow checks, 8 codegen
units, object output) against the `net_utils` rlib built by `RE-012-node115-client-write-poll-partial/build.sh`, the
reconstructed net-utils source in which `Client` is `{ stream: Option<Stream>, description: String, address:
SocketAddr }`. Inference: the layout of the reconstructed `Client` agrees with #115 at every offset this body touches;
the source of `Client` is a reconstruction, not recovered node source. With one codegen unit the probe emits a
517-byte drop (callees inlined), recorded here only as a scratch control (not in offline.log).

## Reproduce

    P=research/work-items/RE-002-i11389-p20-client-drop
    A=$(sh $P/build.sh "$(mktemp -d)")
    python3 $P/census.py --rebuild "$A"
    python3 $P/census.py

`offline.log` is the full run: two independent builds (A, B) for `--generate`, which requires identical bodies from
both, then a third clean build (C) for `--rebuild`. The registry rows
(`research/byte-windows/p20-net-utils-client-drop.json`) store the unlinked probe body; its relocation fields hold
zeros, not values copied from #115.
