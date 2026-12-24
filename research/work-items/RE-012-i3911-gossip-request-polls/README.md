# RE-012 #3911 | What does one gossip RPC request do around the exchange?

Transport, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static ELF comparison only. The model is compiled, never linked or run, and no
captured program was executed.

## Evidence

Three complete FDEs had no window on main. Ends are exclusive.

| Function (names from the model) | Range | Bytes | Direct callers |
| --- | --- | ---: | --- |
| `gossip_rpc_request` poll | 0x2ae0100..0x2ae0917 | 2,071 | 0x2ad7140, 0x2adce40, 0x2ae0920 |
| `gossip_rpc_request` poll | 0x2cb1eb0..0x2cb2563 | 1,715 | 0x2cc1120 (two calls) |
| exchange drop | 0x2c8a330..0x2c8a5f7 | 711 | 0x2cb1eb0, 0x2cc1120, 0x2c8f3f0, 0x2c944c0 and others |

Both polls are the same source function at `node/src/gossip_rpc_client.rs:73`.
It copies the 24-byte request and the address reference, starts a ten second
transfer named `gossip_rpc_request` through the two `base/src/lu.rs` wrappers
(lines 16 and 33) and polls the exchange at 0x2b69d20. When the time is up it
formats `lu::timeout {label}: {error}`, wraps the text once more as
`request err: {error}` and returns it as an error with tag 0x2f. A finished
exchange is returned unchanged, so callers cannot tell a timeout from a failed
request except by the text.

The two polls differ only in what the compiler inlined. The first contains
tokio's `timeout` constructor, the second calls it at 0x2b146a0. The exchange
drop is the second copy of 0x2a9d0a0 (455 bytes) with the connect retry drop
and the frame read drop inlined.

## Implementation and comparison

[user](user/src) holds the request and its callers. The stream, retry, codec
and timeout model is the one of the
[exchange drops packet](../RE-012-i3911-exchange-future-drops/), used by path and
unchanged. Compared with that packet the request takes the request value
instead of a reference, maps the timeout to the node error, and the error type
is 72 bytes (56 before).

One crate gives all three bodies, and in the same build the exchange poll 0x2b69d20 and the
drops 0x2a9d0a0 and 0x2aaece0 of the [exchange poll packet](../RE-012-i3911-gossip-exchange-poll/).
The callers in [lib.rs](user/src/lib.rs) and [peers.rs](user/src/peers.rs) are
build devices, not claims about the node:

- `survey` awaits the request twice and is used once inside a tokio `Timeout`
  and once directly, so rustc copies the request poll into two codegen units.
  The Timeout's unit also has the `timeout` constructor, which is inlined there.
- `refused` gives anyhow's `format_err` a second format string. Otherwise the first argument is
  folded into it.
- `probe` is a second user of the connect, write, header and body drops, which keeps
  them out of line in the exchange drop.
- Six units keep the crate root apart from `alloc::raw_vec`. With three
  units `RawVec::drop` is inlined before thin LTO, the two tests of the retry
  note fold into one and the exchange drop has 706 bytes.

[build.sh](build.sh) builds twice with rustc 1.95.0, thin LTO and overflow
checks. [cc](cc) keeps the objects instead of linking the target program.

    bash research/work-items/RE-012-i3911-gossip-request-polls/build.sh work/pa work/pb
    python3 -B research/work-items/RE-012-i3911-gossip-request-polls/compare.py work/pa work/pb

[compare.py](compare.py) uses the measurement of the exchange poll packet. It
requires equal extents, all bytes outside the relocation fields, the unwind
program and the LSDA call-site rows. Each relocation symbol binds one to one
with a target address, and import names must agree.
[records.json](records.json) lists the fields and [rebuilt.bin](rebuilt.bin) is
the unplaced compiler output.

| Start | Fixed bytes equal | Fields | Call sites |
| --- | ---: | ---: | ---: |
| 0x2ae0100 | 1,847/1,847 | 56 | 25 |
| 0x2cb1eb0 | 1,527/1,527 | 47 | 22 |
| 0x2c8a330 | 619/619 | 23 | 14 |

Controls. Changing any one fixed byte is rejected. The earlier form of the
request (timeout left as an anyhow error) gave 1,466 bytes for the second poll.
[offline.log](offline.log) has the output.

## Callees

18 of the 21 functions that the first poll refers to, 16 of 18 of the second
and 7 of 10 of the drop are equal outside their own fields, the exchange poll
and both exchange drops included. The other bindings rest on position
and one-to-one use only.

- 0x2a94660 (18) and 0x2c83130 (143) drop the node's result type, which is reduced here (44).
- 0x2b41590 and 0x2cd4190 are cold anyhow bodies in a section that the reader does not list.
- 0x5cf2b50 has the same extent and 154 different bytes (another inlining of the runtime handle).
- 0x2ca0790 is 136 bytes and 210 here, 0x2caaf60 is 273 and 269 here. 0x635de30 is jemalloc.

## Remaining gaps

- The third copy at 0x5a6a640 (6,506 bytes) has the exchange inlined as well. The same source gives
  6,498 bytes, with 1,187 of 1,193 instructions equal in sequence. No credit is taken.
- Names, module paths and the split into two crates are inferred.
- No raw or placed whole-binary match, gate or source-tree change.
