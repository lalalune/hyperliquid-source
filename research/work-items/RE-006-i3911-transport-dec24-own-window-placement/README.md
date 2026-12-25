# RE-006 #3911 · Relocation placement of nine transport windows

- Component: `transport`. Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Parsed, never run. Nothing built is run.
- The windows were already matched outside their relocations by six `RE-006-i3911-transport-dec24-*` packets. This packet
  places the relocations and updates their entries in this worker's own shards. No gate changes.

## Result

| Window | Function | Raw equal before | Now | Open relocations |
| --- | --- | ---: | ---: | ---: |
| 0x2ceda40 | metered send, listener task | 509 | 525/525 | 0 of 6 |
| 0x2cedc50 | metered send, state view | 408 | 424/424 | 0 of 11 |
| 0x2cedf60 | metered send, mempool item | 406 | 422/422 | 0 of 6 |
| 0x5ab2680 | TcpClient connect poll | 1903 | 2005/2009 | 1 of 68 |
| 0x5ab2e60 | TcpClient write poll | 2876 | 3041/3053 | 3 of 94 |
| 0x5a35480 | in-message forwarder | 2553 | 2744/2760 | 4 of 73 |
| 0x4772530 | lock observer factory | 1159 | 1195/1203 | 2 of 22 |
| 0x2b788e0 | listener frame poll | 5134 | 5447/5454 | 2 of 146 |
| 0x5ab4390 | frame poll | 5760 | 6049/6077 | 7 of 162 |

Together 20,708 → 21,852 of 21,927 bytes (+1,144). "Before" is the registry with
[fp-relocations-wave5](../RE-012-i3911-transport-fp-relocations-wave5/README.md).

## Source positions

Panic locations hold file, line and column, so they show where code stood in the original files. [layout.py](layout.py)
moves the matched functions, unchanged but for white space and comments, to these positions with `include!`. The compiled
bodies stay byte-identical to the six packets (checked by `--rebuild`), and the locations then match by content.

| File | Positions | Observation |
| --- | --- | --- |
| `base/src/lu.rs` | 16:16, 24:16, 33:16 | column 16 is the brace of `) -> Result<T> {`, a signature over several lines |
| | 35:15 | two lines below the third brace: the `timeout(..)` call |
| `net_utils/src/tcp/tcp_client.rs` | 25:70, 45:84, 50:115, 55:13 | connect, write, inner write, and its `async` block |
| `net_utils/src/tcp/read.rs` | 24:77, 35:13, 51:47 | frame reader, its limit report, the body slice |
| `net_utils/src/tcp/tcp_stream.rs`, `write.rs` | 50:73; 25:98 | header read; raw write |
| `net_utils/src/channel.rs` | 117:30 | the receive wrapper of the forwarder's queue |

Which function stands at a position is observed. Names and the text between positions are not. `lu.rs` 33:16 is one
function in #115; the write/connect packet needs two spellings of it, so both are put at that position.

## Method

All nine windows are `0xCC` in the image used for lookups. [place.py](place.py) uses the rules of the transport 4/4 packets
and adds the ones described at its top. Fields by rule, equal to #115 / not equal:

| Rule | Fields | Rule | Fields |
| --- | ---: | --- | ---: |
| `content` | 330/3 | `role` (input) | 22/0 |
| `witness` | 40/4 | `declared` (input) | 10/0 |
| `unanimous` | 19/1 | `library` (input) | 6/0 |
| `tls` | 16/0 | `near-ref` (heuristic) | 38/4 |
| `sole` | 2/0 | `near` (heuristic) | 14/4 |
| `group` (heuristic) | 62/0 | `sibling` (heuristic) | 10/0 |

Three more fields have no rule. A field whose value is not that of #115 is left open, with the rejected value in
[records.json](records.json).

## Limits

- **Blind means that no lookup reads the nine windows.** It does not mean the rules were fixed in advance: `group`, `tls`,
  `library` and `role` were written and adjusted after seeing which fields of these windows came out wrong. Their
  precision here says little about other windows. The final comparison with #115 decides what is registered.
- `role`, `library` and `declared` (38 fields) take the identity of a callee or cell from other packets, by registry label
  or by address. For these the harness has a stand-in or another version. They are inputs, not findings.
- The compiled function of a window is selected by its code outside the relocation fields.
- Still open (19): copies of `String`/`LimitedDisplay` formatters and `eager::destroy` that only their users tell apart;
  `anyhow` and `chrono` helpers whose compiled form differs; two timeout drops; three `CURRENT_PARKER` offsets.

## Reproduce

    p=research/work-items/RE-006-i3911-transport-dec24-own-window-placement
    python3 -B $p/verify.py --self-test             # seconds, no compiler
    python3 -B $p/verify.py --rebuild --self-test   # 6 packets twice, one to two minutes
    python3 -B -m unittest tests/test_transport_i3911_dec24_own_window_placement_115.py

[offline.log](offline.log) is the output of the second command.
