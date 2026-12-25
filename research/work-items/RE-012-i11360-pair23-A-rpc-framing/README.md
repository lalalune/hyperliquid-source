# RE-012 #11360 · Port context for accepted ClientBlocks replies

Component `node-runtime`. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Isolated test baseline `979e2fa219541d989738686f494d3d5c00d0d557`.
The listener integration was subsequently rebased onto
`235301406f18926c24928a38a6b54c74c360257e`. The newer
[process packet](../RE-012-i11360-client-records-between-processes/README.md)
already covers stake-aware record exchange, stream service and peer limits.
The [connection packet](../RE-012-i11360-live-connection-wire/README.md)
documents the separate greeting and RPC connections.
This packet covers a remaining issue with the accepted RPC port and the
compression threshold. The rebase preserves the peer registry, stake-based
dispatch, port 4001 service and local fallback. The rebased outer module
was syntax checked. The isolated test results below predate the rebase.

## Evidence

Change types: non-ui

Proof of change: In `src/hl-node/src/loopback_sync.rs` both RPC listeners
handed accepted sockets to `FramedTcpStream::new`. That constructor uses
`peer_addr.port()` for compression. A client bound to 3999 could therefore
cause the listener on 4002 to skip compression. Both adapters now pass the
requested local bind port to the writer. The ABCI greeting and outgoing
socket paths are unchanged. The listeners consume the already locked
`node115-gossip-rpc-request` decoder with a fresh logical limit of 1,000.
Malformed prefixes end the exchange before application dispatch. Prefix
success discards the remaining bytes of that frame.

Test results: Four isolated Rust tests passed. The two-process test matched
three complete responses from the interpreted codecs. The port-3999
comparison matched three additional control frames. Two operand mutations
flipped the #115 marker. Giving the Rust writer port 3999 in place of the
requested 4002 failed the 14-row test as expected.

Runtime logs: [offline.log](offline.log) records the comparisons and
[wrong-port.log](wrong-port.log) preserves the failed Rust control.
[frames.tsv](frames.tsv) contains the complete bytes, including headers.
All fixtures are synthetic. Only the Rust test and static analysis ran.
No TCP sockets, captured programs, private keys, signing or peer services
were used.

### Selected dataflow

All addresses are linked ELF VAs. [native.tsv](native.tsv) preserves the
selected byte ranges and [fdes.tsv](fdes.tsv) binds their enclosing unwind
ranges to the target. The ranges have exclusive ends.

* The ordinary initialization path at `0x5a5e3eb` puts 4002 in AX and
  stores it at worker `+0x896`, six bytes into the IPv4 record. The
  `+0x8f8` and `+0x8b0` pointers lead back to that record. The copies
  beginning at `0x5a5ee4c` place it at `+0x980` and separately at
  `+0x9c0`. The latter supplies the address for the bind helper called
  at `0x5a5ef5b` via `0x64e70a8`, whose RELATIVE target is `0x475b3f0`.
* On successful IPv4 registration, `0x5a5f18f..0x5a5f1b0` selects the
  retained word at `+0x986`. The store at `0x5a5efc7` puts CX at
  `+0x948`. The 24-byte tail starting at `+0x938` passes this word
  through stack `+0x26a0`, `+0x50` and `+0x1b0` into the listener
  `+0x860` record at `+0x880`. See `0x5a5f1cf..0x5a5f2ae`.
* The ordinary accept setup at `0x5a60032` supplies `worker+0x860` in
  RCX. The jump to `0x5a5f652` stores this pointer at `+0x988`.
  On the accepted path `0x5a6030b` reloads it, and `0x5a60312` reads
  a DWORD at pointer `+0x20` for ECX. The constructor through
  `0x64e7540` at `0x5a60328` resolves to `0x4784d00`. It saves ECX in
  EBP, and `0x4784da7` writes only BP to stream `+0x90`. This
  resolves the selected RPC input left open in the
  [constructor map](../RE-012-tcp-context-port-115/ROUTE-MAP.md).
  It assumes normal helper returns, preservation of retained fields,
  no alias mutation and the selected initial successful bind and accept.
  Error and resumed paths need separate tracking.
* For a frame writer given that stream context, `0x5ab6d0e..0x5ab6d35`
  tests size at least 1,025 and unsigned 16-bit `port - 4000` below
  65,534. The exclusions are 3998 and 3999. The simulated frame writer
  gets the selected word explicitly. The intervening scheduler and
  object moves from construction to writing remain unverified.

### Exchange and comparison

The RPC child supplies 1,000 at `0x5a60f4d` and dispatches the 24-byte
decoded request at `0x5a61539`. For rounds 18 through 31 the Rust parent
writes `00 00 00 03 00 00 12 1f`. The first five bytes encode a raw frame
of length three. The remainder contains request tag zero and the two
inclusive round numbers. See `0x5aac6a0` and the
[handler](../RE-005-node115-gossip-request-handler/README.md).

The child runs the same `exchange` as the listeners, with the real
`GossipRpc::respond` cache as its responder. The parent receives binary
bytes on a separate pipe from the test runner's text, checks every byte,
decompresses, checks all logical body bytes and requires successful typed
decode at the measured charge and failure one byte below. The cache is
populated from synthetic QC rows with no votes, proofs or attachments.
No opaque local block lengths appear inside these replies.

| Clients | Body bytes | Logical charge | 4002 wire bytes | 3999 control bytes |
| ---: | ---: | ---: | ---: | ---: |
| 2 | 149 | 412 | 154 | 154 |
| 13 | 952 | 2,590 | 957 | 957 |
| 14 | 1,025 | 2,788 | 195 | 1,030 |

The 14-row response starts `00 00 00 be 01 01 04 00 00` on 4002.
The outer length is 190 big-endian, the marker is 1, and the inner
length is 1,025 little-endian. The control starts `00 00 04 01 00`.
Port 3999 is only a compression comparison here.

[replay.py](replay.py) reuses the
[Client interpreter](../RE-012-i11360-client-reply-results/README.md)
and [writer interpreter](../RE-012-i3911-frame-writer-replay/README.md).
It supplies a 2,048-byte output area, simulated bump allocation and memcpy.
The `0x5aac7c0` reader result goes through a pointer wrapper into
`0x5aaa810`, which calls `0x4fb65f0` per row. After checking the exact
body, a fresh simulated frame writer `0x5ab6ce0` and `0x5ab5be0`
receives those bytes. This uses the existing allocator, clock, timer,
observer and successful poll-write models. It compares unmodified bytes
without masks. The controls change only the interpreter's private view at
`0x5ab6d10` and `0x5ab6d21`. The first raises the threshold by one,
and the second shifts the port exclusion. Additional Rust tests cover
truncations, invalid tags, nonminimal widths, suffixes, malformed frames,
oversize raw and compressed inputs and interrupted socket writes.

## Reproduce

From the integrated repository root with the pinned input and toolchain,
use the following isolated commands. The temporary probe compiles the
actual module directly against locked local library builds.

```sh
p=research/work-items/RE-012-i11360-pair23-A-rpc-framing
python3 -B "$p/replay.py"
d=$(mktemp -d "$PWD/work/i11360.XXXXXX")
export CARGO_BUILD_JOBS=1 CARGO_PROFILE_DEV_DEBUG=0 CARGO_INCREMENTAL=0
export CARGO_TARGET_DIR="$d/target"
cargo +1.95.0 build --offline --locked --manifest-path src/node-runtime/Cargo.toml --lib
cargo +1.95.0 build --offline --locked --manifest-path src/node115-gossip-rpc-request/Cargo.toml --lib
ln -s "$PWD/src/hl-node/src/loopback_sync" "$d/loopback_sync"
echo 'mod loopback_sync { mod client_rpc; }' > "$d/probe.rs"
lib="$d/target/debug"
rustc +1.95.0 --edition=2024 --test "$d/probe.rs" -L dependency="$lib/deps" \
  --extern node_runtime="$lib/libnode_runtime.rlib" \
  --extern node115_gossip_rpc_request="$lib/libnode115_gossip_rpc_request.rlib" \
  --extern net_utils="$(echo "$lib"/deps/libnet_utils-*.rlib)" -o "$d/probe"
"$d/probe" --test-threads=1
```

For the negative control, use a separate probe directory. In place of
the directory link, make a directory `loopback_sync` there and link
`loopback_sync/client_rpc` to the real tests directory. Copy
`client_rpc.rs` into the new `loopback_sync` directory replacing
`prepare_write(&reply, bind_port)` with `prepare_write(&reply, 3999)`.
Recompile and run the same test. `--write` on the Python replay
regenerates the three TSV files. For a full crate check after integration,
use `cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml --lib loopback_sync::client_rpc::tests -- --test-threads=1`.

## Limits

The isolated probe exercises the production frame exchange and runtime
cache over pipes. The TCP adapter was compiled but uncalled. The outer
listener patch was parsed and checked for applicability. Full executable
build, two-build identity, native layout, allocator, relocation and vtable
closure, a pair of full node processes, the no-stakes fallback,
connection policy, authentication, version negotiation and the authorized
24-hour network test remain open. No gate or byte credit is requested.
Next, compare the engine-backed responder and the runtime cache on the
same independently validated set of retained Clients.

