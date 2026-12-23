# RE-012 #11360: byte sequence of one live connection, and its codecs in both directions

- Component ID: `node`, gossip stream (port 4001) and gossip RPC (port 4002).
- Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual addresses.
- Reference commit: `4c7214241e`.
- Claim status: rows in the TSV files are observations from interpreting the target bytes. Role names, and
  the names in the "Meaning" column, are inferences. Unknown fields are listed separately.
- Scope: a non-validator node dials a peer, is accepted for live streaming, receives its first messages, and
  sends its first request. Excluded: which peer is chosen, peer limits, retry timing, consensus connections,
  and any contact with a real peer.

## The sequence

The dialer writes one message on port 4001 and then only reads. Its first *request* goes over a second TCP
connection, to port 4002, which carries no greeting. Every message is one frame:
`length` (u32, big endian), `marker` (0 raw, 1 LZ4), then the body. A body of at least 1025 bytes is
compressed, unless the port recorded for the peer is 3998 or 3999.

| Step | Direction | Body writer (caller) | Frame writer | Frame reader (body limit) | Body reader |
| --- | --- | --- | --- | --- | --- |
| A1 greeting | dialer to 4001 | `0x5860f30` > `0x58235d0` (`0x5a668d8`) | `0x5ab6ce0` | `0x2b788e0` (1,000) | `0x2700010` > `0x2ce1590` |
| A2 reply | listener to dialer | `0x2700cc0` > `0x232b860` (`0x2b7a182`) | `0x2b7a290` | `0x5ab4390` (1,000; 4,000,000,000 if A1 asked for state) | `0x5860cd0` > `0x5821aa0` |
| A3+ stream | listener to dialer | `0x5861530` > `0x5823480` (`0x5a63138`) | `0x2b7a290` | `0x5ab4390` (10,000,000) | `0x5860bb0` > `0x4eff5f0` |
| B1 request | dialer to 4002 | `0x5861830` > `0x58241f0` (`0x5a6b4b8`) | `0x5ab6ce0` | `0x5ab4390` (1,000) | `0x5860970` > `0x5aac6a0` |
| B2 response | server to dialer | `0x58616b0` > `0x5822f70` (`0x5a61082`) | `0x5ab6ce0` | `0x5ab4390` (by request) | `0x58606f0` > `0x5aac7c0` |

[calls.tsv](calls.tsv) has 26 of the direct calls behind this table; `verify.py` decodes each from the binary
and checks which FDE contains it. The step from stream producer `0x5a63100` to the listener's queue is an
indirect call and rests on the earlier [receive-select](../RE-012-node115-receive-select/README.md) and
[connection update](../RE-012-node115-gossip-connection-updates/README.md) packets.

This corrects one attribution. The [w19 greeting packet](../RE-001-i11360-w19-gossip-greeting-roundtrip/README.md)
used the greeting writer `0x2cd8270`. That writer belongs to the connector `0x2b67e50` (call at `0x2b6846e`).
The stream dialer `0x5a64aa0` reaches a different writer, `0x58235d0`, which an earlier
[wire encoder packet](../RE-005-i3907-wire-encoders-emulation-115/README.md) had measured without linking it to
the greeting. Both write the same bytes.

### Fields

`u32` and `u64` are varints: below 251 one byte, otherwise 251, 252 or 253 followed by 2, 4 or 8 bytes, little
endian. The budget is charged 4 or 8 before the read, whatever the encoded width.

| Step | Bytes | Written at | Read at | Meaning |
| --- | --- | --- | --- | --- |
| A1 | 1 raw byte | `0x582361c` | `0x2ce15cc` | ask for the full state; 0 for a live stream; 2 and up rejected |
| A1 | u32 | `0x582363d` / `0x5823655` | `0x2ce15ef` | broadcast group: 0 whole blocks, 1 split; others rejected |
| A1 | zero byte | `0x582367b` | `0x2ce1662` | connection id, only 0 (live) accepted |
| A2 | u32 = 3 | `0x232b91a` | `0x5821ae8` | live stream accepted. Tags 0, 1, 2, 4, 5: see the greeting packets |
| A3 | u32 = 0 | `0x4fb5d15` | `0x4eff60c` | a block follows |
| A3 | signature, header, option byte and proof | `0x4fb5d72`, `0x4fb5d92`, `0x4fb5db4` | `0x4eff6db` | grammar in [client block success](../RE-001-node115-client-block-success-grammar/README.md) |
| A3 | 1 raw byte, then count and (32-byte hash, length, bytes) rows | `0x4fb5de4` / `0x4fb5f1a`, `0x4fb5dfb` | `0x4eff82f` | attachments: absent, or present and possibly empty |
| A4 | u32 = 1, u64 length, bytes | `0x4fb5e32`, `0x4fb5e56`, `0x4fb5e8a` | `0x4eff642` | one transaction bundle, not parsed here |
| B1 | u32 0, 1 or 2 | `0x5aaaba2` / `0x5aaac07` | `0x5aac6b2` | client blocks, peers, status |
| B1 | u64, u64 (tag 0 only) | `0x5aaabbe`, `0x5aaabd7` | `0x5aac726`, `0x5aac73e` | first and last round wanted |
| B2 | by request | `0x5aaa810` | `0x5aac7c0` | [client reply packet](../RE-012-i11360-client-reply-results/README.md) |

Frame timing, from the call sites: `0x2ad43da` (listener `0x2ad0db0`) stores tag 0 at `0x2ad4397`, so the
chunk deadline is the default 20.0 s; the sibling call `0x2ad03b2` (listener `0x2accee0`) stores tag 1 and
60.0. The greeting, request and response writes also store tag 0.

### Fields still unknown

- Certificate scalars 0, 1, 3 and 4, and the scalar in a timeout vote. The replay code uses scalar 2 as the
  round. Scalars 0 and 1 are compared with the node's own pair and a mismatch is reported as a hardfork
  ([session packet](../RE-012-node115-gossip-nv-session/README.md)); which of the two is which is not
  established.
- No version string or network name appears in A1, A2 or B1. Whether the peer checks one through another
  route is not known.
- What the listener sends first after A2 depends on its queue. Group 1 receives transaction messages before
  the matching block; the relative timing between two real nodes is unmeasured.

## What was checked

`native.py` runs the target functions through `tools/x86_115.py`. Allocation, release, in-place shrink,
memcpy, memmove, memcmp and the clock are scripted; the release of a decoded block whose attachments fail
(`0x5a8d7c0`) is recorded, not run. 91 functions execute ([fdes.tsv](fdes.tsv), with extents, hashes and the
number of instructions reached).

[vectors.tsv](vectors.tsv), 103 inputs. Each goes through the codec with a budgeted slice reader and through
the caller's wrapper, which must agree. When it decodes, the value #115 built in memory goes to the opposite
writer; the sizing pass must equal the bytes written, and the reader must accept them and give a stable result.

| Message | Inputs | Accepted and written back | Rewritten differently |
| --- | ---: | ---: | ---: |
| greeting (A1) | 18 | 7 | 2 |
| request (B1) | 31 | 15 | 2 |
| stream (A3, A4) | 54 | 28 | 10 |

The stream writer `0x5823480` and request reader `0x5aac6a0` are not run by any earlier packet I found.

1. All three wrappers accept trailing bytes. In `0x5860970` the consumed length sits past the 32 bytes that
   `0x58609c1` copies out, so the caller does not receive it.
2. Non-minimal integers are accepted and written back in minimal form.
3. **The stream reader turns certificate votes into maps.** Signers are sorted by their 20 bytes and the last
   row of a repeated signer wins, in quorum and timeout certificates, their optional certificate, and the
   commit proof. Of the 10 stream rows that change, 8 are this. The budget is charged for every wire row.
4. A transaction length above the bytes left is a distinct error (tag 1) after the length is charged; a
   length above the budget is the limit error.

[transcript.tsv](transcript.tsv) is the whole sequence, 7 frames. #115 code writes each body, the sender's
frame writer frames it, the receiver's frame reader reads it, and the receiver's body reader decodes it. The
frame code runs in the harnesses of the [frame reader](../RE-012-i3911-frame-reader-replay/README.md),
[frame writer](../RE-012-i3911-frame-writer-replay/README.md) and
[listener writer](../RE-012-i3911-listener-writer-replay/README.md) packets. One frame is LZ4. Peer ports
50000 and 50001 stand for ephemeral client ports. The seven frames are separate runs; no state is carried
from one to the next, and no socket is involved.

[controls.json](controls.json): six one-byte patches of the target, each changing between 2 and 15 rows.

## Rust reconstruction

`src/node-runtime/tests/live_connection_wire_115.rs` replays both files. Charge, unread bytes, error text and
re-encoded bytes are compared for `TcpGreeting`, `net_utils::GossipRpcRequest` and `NvWireMessage`, and charge
and errors for the structural `ReplayWire`. The transcript test decodes, re-encodes and re-frames every step.

Before this change 8 of 103 rows failed, all of them finding 3: `NvWireMessage` kept repeated and unordered
votes, although the response path already merged them. Both now call one `normalize_block`. The retained
failure is in [offline.log](offline.log). No other difference was found.

`gossip_rpc.rs` is pinned by the manifest of `RE-012-i3927-firewall-gossip-quorum-emulation-115`; that one
digest is updated, and its test still passes.

## Reproduce

```sh
p=research/work-items/RE-012-i11360-live-connection-wire
(cd $p && sha256sum -c MANIFEST.sha256)
python3 -B $p/verify.py --self-test
cargo +1.95.0 test --offline --locked --manifest-path src/node-runtime/Cargo.toml --test live_connection_wire_115
```

Linux x86-64, Python 3.12 standard library, rustc 1.95.0. `verify.py` needs the authenticated artifact.

## Limitations

- All signers, signatures and hashes are synthetic; no signature is checked. Certificates have at most three
  signers, so the long sort and the tree-backed map are not reached.
- Invalid timestamps, allocation failure and unwinding are not exercised.
- The wrappers run with selector 0, the direct path. The response reader selects the other path for limits
  of 100,000,000 and up (`0x5a6b6ce`); that blocking path is not run, and the flag was not traced at every
  other call.
- `GossipRpcRequest` response limits, the producer's choice between whole and split sending, and the socket
  calls are taken from the packets cited above.
- Agreement here is between #115's code and itself, and with the Rust crates. It is not a connection between
  two running nodes. No progress gate changes and no byte window is registered.

Next question: do two processes built from this repository exchange real client records over loopback with
these exact bytes, including the split-group order of transactions and block?
