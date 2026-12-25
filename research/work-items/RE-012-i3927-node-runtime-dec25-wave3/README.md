# RE-012 #3927, dec25 wave 3: `verify_peer` future poll (1 FDE, 2,619 B)

- Target: Linux x86-64 hl-node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- No gate changes. The captured binary is parsed, never run. The harness is compiled, never run.
- `0x2ae0920` equals compiled Rust outside the relocation fields, over its complete `.eh_frame` FDE.
  `tools/unwind_compare_115.py` gives `equal`. Tag: node-runtime, first-party (location `node/src/node.rs:921:72`).
- **Build condition:** the response is held in a value larger than itself (`unread` in `harness/user/src/node.rs`). See below.

Earlier packets read this function without a code match: [stages](../RE-008-verify-peer-115/),
[connection error](../RE-008-node115-verify-peer-connect-error/) and [gossip side](../RE-012-node115-gossip-verify-peer/).
The request client, stream and timeout wrapper are the matched models of
[request polls](../RE-012-i3911-gossip-request-polls/) and [inlined timeout](../RE-012-i3911-gossip-request-inlined/), used by path.

## Observed

1. The IPv4 address is copied into the future twice. A `Peers` gossip RPC request goes to it. A failed request is returned as it is.
2. The response is moved to a stack slot of its own and dropped. Nothing reads it.
3. A stream is connected to port 4001 of the same address, with a 5 second limit under the label `verify_peer`.
4. An expired limit formats `lu::timeout verify_peer: ...` and drops it. That case and a connection error give the same variant (tag `0x34`).
5. A connected stream is dropped and the result is `Ok`.

## What the bytes required

| Source form | Effect |
| --- | --- |
| `&{ ip }` in the request | the second copy of the address, at `+0x9` of the future |
| `SocketAddr::from((ip, port))` | only the fields of the V4 address are stored. `SocketAddr::new(IpAddr::V4(..), port)` adds two stores |
| The wrapper that sets the transfer flag (`lu::transfer`) | the flag byte is 1 |
| The timeout wrapper has this one caller for its future type | the wrapper is inlined |
| The response is part of the value of the statement | both drops before the connection share one landing pad; the slot is live from before the await |
| That value is larger than the response | the response is copied to a second slot (6 instructions). In a value of the same size the copy disappears: 2,577 B |

About 400 other forms of the first statement were built. The nearest without the larger value had one landing pad more (2,633 B).
A larger value whose other part is written has one store more (2,630 B).

## Inferred, not established

- `unread` is a build device. It shows that the response is in a larger, partly unwritten value, not what that value is in the node.
- `verified` only keeps the function out of line. The node has four direct callers, which are not modelled.
- All names except the source paths and the label. Each source form above is one that gives the bytes, not the only possible one.
- The callees are not credited here.

## Checks

`verify.py` checks the target digest, the complete FDE, equality outside relocation fields, the cases of the three jump tables, that
each direct call lands on an FDE start or in the PLT, that referents and destinations correspond one to one, every named destination,
the four source locations, the label, the limit and the message texts. `--rebuild` makes two offline builds, each with an empty
`CARGO_HOME`, and requires the committed body. `--self-test` rejects one flipped bit at every byte outside the relocation fields plus
six structural corruptions. `offline.log` has the output. `harness/Cargo.lock` has no registry entry.
