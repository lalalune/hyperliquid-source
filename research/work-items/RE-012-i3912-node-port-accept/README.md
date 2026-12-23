# RE-012: NodePort accept loop at 0x2afae20

[#3912](https://github.com/lalalune/hyperliquid-source/issues/3912), component node-runtime.
Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static work only. Neither the node nor the harness was run.

## Result

| Function | Bytes | Raw equal | Outside fields | Fields | Frame, CIE, personality, LSDA |
| --- | ---: | ---: | ---: | ---: | --- |
| 0x2afae20 | 3,586 | 3,205 | 3,203 of 3,203 | 95 | equal |

The poll of the loop that accepts a peer, retries after one second on any error and otherwise
returns the stream and the peer address. [Earlier work](../RE-012-node115-incoming/) compiled this
loop to 4,560 bytes and left it as an unequal extent. Its two callers are the polls 0x2ad5980 and
0x2ad6560 of node/src/connections.rs.

One forced compiler decision is part of this result, see below. It moves no byte of source into the
output, but the match is conditional on it.

## Observations

* Six nested states, each with its own dispatch table: the loop (+0xc9), the listener (+0x198),
  Tokio `TcpListener::accept` (+0x190), `async_io` (+0x118), `readiness` (+0x188) and the scheduled
  I/O readiness (+0x180). The seventh table decodes the tag of `std::io::Error`.
* The Tokio Locations name lines of 1.53.1. The two others are node/src/node_port.rs 45:117 and
  net_utils/src/tcp/tcp_listener.rs 17:67.
* The wait gets 1.0 (0x3ff0000000000000) and the `anyhow::Error` at +0xd0 is dropped after it.
* A captured flag moves from +0xca to +0xc8 at the start and is never read afterwards.
* An IPv6 peer gives the error `ip not v4`.
* The stream constructor 0x4784d00 is called through the GOT, so it belongs to another crate and is
  not generic at the caller.

## What the source form decides

| Change from [the harness](harness/src/main.rs) | Bytes |
| --- | ---: |
| none | 3,586, equal |
| Tokio 1.52.3 (`Sleep` without `Option<Timer>`), and the two changes below | 3,397 |
| flag not used after the wait | 3,520 |
| `match peer { V4 => ip, _ => return Err }` in place of `match peer.ip() { V6 => return Err, V4 => ip }` | 3,520 |
| `let SocketAddr::V4(v) = peer else { return Err }` | 3,536 |
| `bail!` in place of `return Err(Error::msg)` | 3,586, the result tag is stored in another form |
| `PollFn` inlined | 3,660 |

The two 3,520-byte builds are the same one: it had both changes. The user of the flag is not
visible in the node. The harness passes it to an empty function, which keeps it in the future.

## The forced decision

The node calls `PollFn::poll` of `tokio::task::coop::poll_proceed` at 0x2cde0d0, a registered body
of 163 bytes next to the consensus polls. This is its only call. A second accept loop at 0x2cc02d0
holds the same code inline. In a small program ThinLTO imports the body (about 45 IR instructions)
and inlines it. Changing the number of units, the import limit or the number of callers did not
reproduce the call without also keeping other calls that the node has inlined. The build therefore
compiles once, reads the symbol, and compiles again with `-force-attribute=<symbol>:noinline`.
[check.py](check.py) prints the size without it. Why the node did not inline this call is open.

## Check

[check.py](check.py) compares every byte outside the relocation fields. It resolves each field and
compares what it names: entries of the seven dispatch tables as code offsets, Locations by file,
line and column, strings by content, imports by name. Each callee has one address and each address
one callee. The body of 24 of the 32 callees compiled here equals the node body outside its own
fields. The eight others are listed by size in [offline.log](offline.log): the harness lacks the
other users that decide their inlining, or stands for a project function (0x4784d00). The unwind
record goes through [unwind_compare_115.py](../../../tools/unwind_compare_115.py). The one TLS field
is the standard IE to LE rewrite of `mov`, checked by [byte_progress.py](../../../tools/byte_progress.py).

Controls: 60 changed bytes, exchanged callees and changed table entries are all rejected.

```sh
P=research/work-items/RE-012-i3912-node-port-accept
python3 -B $P/check.py --build work/accept-a | diff - $P/offline.log
python3 -B $P/check.py | diff - $P/offline.log
python3 -B -m unittest discover -s tests -p test_node_port_accept_115.py
```

Two builds in new directories gave the same bytes. Needs Rust 1.95.0 and the locked crates in the
Cargo cache.

## Limits

First-party file names come from the node, line numbers of the harness do not agree with them and
are not compared. Names of the flag and of the functions in the harness are inferred. Placement of
relocated operands in a whole ELF is not claimed. No gate changes.
