# RE-012 #11360 B | Port 4002 request dispatch and rejection frames

Component `node-runtime`, with `transport` and `serialization` dependencies.
Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference commit `979e2fa219541d989738686f494d3d5c00d0d557`.
The 13 selected source inputs were unchanged at the revision in [offline.log](offline.log).
New packet code and evidence are MIT. This is a partial result for #11360.

Can the running node use a prefix decoder directly after reading a gossip RPC frame?
Does a range failure survive the server's reply encoder and the client's reader?
The [request consumer](../RE-005-node115-gossip-request-consumer/README.md)
previously described selected static links. The
[frame-return replay](../RE-001-i11360-w14n48-read-return/README.md) stopped
at the decoder. The [reply comparison](../RE-012-i11360-client-reply-results/README.md)
started from a decompressed body. Here the target's own frame reader feeds
its request decoder, and the resulting handler rejection feeds its timed
reply writer. A second interpreted slice writes a client request and reads
the framed rejection. Both use synthetic input and scripted I/O.

## Evidence

Change types: non-ui

Test results: [offline.log](offline.log) records the final commands, versions and
results. [comparison.tsv](comparison.tsv) holds all 149 original cases, the
Rust outputs, the nominal response budget and the checked frame bytes.
[results.json](results.json) binds the inputs, outputs and 13 mutation controls.
[Instructions](instructions.tsv) are linked ELF VAs, with original bytes and
Capstone text. A separate mode marks context inspected only statically.
[FDEs](fdes.tsv) give linked bounds with exclusive ends, raw file offsets,
full-body hashes and per-FDE site counts. [Relocations](relocations.tsv)
give selected actual ELF slots, types and destinations or imports.

Proof of change: all 146 bodies delivered by the frame reader agree with the
existing Rust request probe on value or error, consumed bytes and charge.
The Rust framed reader and typed request writer agree on all 124 dispatched
cases. For 105 rejection cases, all seven variants, the Rust and interpreted
encoders produced identical reply bodies. Both sides also decoded the other
side's rejection bytes with the same active fields. All 13 one-byte changes
made only in interpreter memory changed an outcome or tripped an invariant.

Runtime logs: [offline.log](offline.log) records the read-only rerun against
the retained records. The captured executable was only read as ELF data.
No sockets, peers, keys, chain data or chain actions were used.

### One bounded exchange

The following sequence uses row `rounds-10`. Both streams and a successful
connection are premises. The source address is 127.0.0.1, the membership
lookup returns false, quota accepts and the simulated cache is empty.

| Phase | Bytes or state | Observed call sites in #115 |
| --- | --- | --- |
| Destination | IPv4 supplied by caller, port 4002 | Static context in FDE `0x5a6a640`. At `0x5a6aa2c` the port immediate is `0xfa2`. The call at `0x5a6b1cf` targets `0x5ab3b90`. Socket creation, TCP handshake bytes and negotiation before this slice are unknown here. |
| First RPC request | `00 00 00 03 00 00 01 0a` | Starting at `0x5a6b452`, request pointer at +0x958. Call `0x5a6b4b8` reaches `0x5861830 → 0x4e481b0 → 0x58241f0`, size pass `0x5aaa740`, writer `0x5aaab70`. The call at `0x5a6b4ff` uses frame shell `0x5ab6ce0`. |
| Receive and dispatch | Big-endian length 3, plain marker 0, variant 0, rounds 1 and 10 | Child starts here at `0x5a60f4d`. Frame read at `0x5a61255 → 0x5ab4390`, timed decode at `0x5a6146e → 0x5860970 → 0x4e4a1e0 → 0x5aac6a0`. Dispatch at `0x5a61539` uses slot `0x64ebfb0 → 0x5a5dbc0`. |
| Handler | Inclusive quota argument 10 with ceiling 10,000. Empty ring yields native words 3, 1, 4 | The call at `0x5a5de3c` goes to the scripted quota boundary. The zero count at `0x5a5df87` takes the empty route to `0x5a5e11f`. |
| Rejection | `00 00 00 03 00 00 01 04` | `0x5a61082 → 0x58616b0 → 0x4e47f90 → 0x5822f70`, size `0x5aaac40`, writer `0x5aaa810`. The length and marker precede ClientBlocks 0, Err 1 and NoClientBlocks 4. At `0x5a610cb` the same simulated server stream reaches `0x5ab6ce0 → 0x5ab5be0`, which offers the bytes at `0x5ab67ec`. |
| Readback | Response budget 100,000,000, decoder selector 1 | After writing on its simulated stream the client computes the budget at `0x5a6b620`. The same stream enters `0x5ab4390` at `0x5a6b78c`. At `0x5a6b8b5` the chain is `0x58606f0 → 0x4e465a0 → 0x5aac7c0`. Stop at `0x5a6b8ba` with the original active words. |

No greeting occurs inside either measured slice. The
[separate port 4001 greeting](../RE-001-i11360-w19-gossip-greeting-roundtrip/README.md)
cannot be prefixed to this RPC on this evidence. The port 3999 local
state exchange in `src/hl-node/src/loopback_sync.rs` supplies no missing
handshake evidence either. No network version or successful introduction is inferred.

### Dispatch observations

* The initial request path sets EDX to 1,000 and clears EDI at
  `0x5a60f80..0x5a60f87`. At `0x5a60fe4` the saved byte at +0x1098
  is zero. It selects the direct decoder even when the outer frame used
  marker 1 and LZ4. Markers 2 and 255 passed the selected raw bodies
  through. Exactly 1,000 bytes passed on both the wire and expanded
  boundary fixtures. The wire header for 1,001, expansion to 1,001 and
  the short LZ4 block all reached the frame-error route.
* The inner wrapper computes bytes consumed at `0x4e4a2cc`. In eight
  suffix cases the outer result still reached the handler. For example,
  `blocks` delivers `00 03 01 02 01`, consumes three bytes, charges 20
  and issues only the first request in the measured dispatch.
  The simulated allocator poisons the released bytes at `0x5a614ab`.
  Dispatch at `0x5a61539` still receives the two original rounds. The
  canonical writer emits `00 03 01`. An EOF check on this request body
  would reject an input accepted by the selected caller. This finding is
  specific to the request path. It gives no rule for validating Client success replies.
* All 22 malformed prefixes reached `0x5a6132b` before dispatch. Six
  peer requests stopped at the collector call `0x5a5dbe9`. Eight
  status requests copied the simulated cached 48 bytes. Five admissible
  ranges reached `0x5a5e1a7` at the collection boundary. The remaining
  105 cases produced typed rejections. `span99` charges 100 before a
  cache miss, while `span100` rejects before quota. For range 3 to 1,
  127.0.0.2 without membership gets `00 01 00`, while exact localhost
  gets `00 01 01 03 01`. The address check precedes range ordering.
* The response limit at `0x5a6b6ce` determines the client's decode
  selector even with the same three-byte error body. Nine rounds give
  90,000,000 and selector zero. Ten and eleven give 100,000,000 and
  110,000,000 with selector one. Under the scripted no-context fallback,
  both direct `0x4e46683` and fallback `0x4e4675e` call the same
  response decoder. The control changing the threshold by one fails at ten.

## Implementation and comparison

[replay.py](replay.py) uses the existing MIT `tools/x86_115.py` interpreter
and imports the [frame reader harness](../RE-012-i3911-frame-reader-replay/verify.py)
for the TLS convention, simulated memory and scripted providers. The
[writer harness](../RE-012-i3911-frame-writer-replay/verify.py) supplies the
poll-write ABI lead. Initial server state uses a ready stream at +0xd48.
The synthetic ring is empty or contains key 42 with first parent round 40.
`member` and `limited` set the lookup and quota outcomes respectively.
The constant status pattern is a copy witness only. All inputs are synthetic.

For each accepted request the client slice starts with the preserved logical
request, a distinct supplied stream at +0x980, and a scripted read of the
server's reply when one was produced. A second server pass takes the Rust
request bytes. [wire.rs](wire.rs) calls the existing locked `net-utils`
frame reader, request/response codecs and response budget function.
Its expected dispatch labels are a fixture model. The stateful Rust listener
and quota map are outside this comparison. The standalone
`gossip-request-probe` independently supplies cursor, charge and diagnostic
fields. Each Rust rejection also enters `0x5aac7c0` directly with the
observed response limit. The `tx_frame` and `rx_frame` columns reconstruct
the full header and body after checking header and body against the scripted
write sink. `poll_read_sizes` concatenates the server reads and, where
present, the client's reads. Control column numbers in results.json are
zero-based within the eight target fields starting at `decoded|used|charged`.

Scripted boundaries include socket reads and successful full writes, runtime
handle and timers, TLS, clock, allocator, byte copies, formatting and error
boxing. The decoder error reporter `0x5aa9050`, rejection display
`0x5aaa0c0`, lookup `0x4fac7e0`, UTC source, period processing
`0x5617370`, quota `0x59db3a0` and context probe `0x5aa5ec0` use
host models. Timing reports are disabled. The quota check validates arguments,
without implementing or testing counter evolution. No comparison masks,
compiled code identity, two-build reproducibility claim or gate change.
The 3,448 distinct interpreted sites across 41 FDEs are bounded observations.
The final comparison uses identical records on regeneration and replay.
During development the read-state assertion was moved before output storage
reuse, a missing Rust output column was corrected, and a stalled pipe run
was terminated and repeated with temporary files. No target mismatch was
suppressed. The packet-local check does not claim repository-wide CI.

## Reproduce

From the repository root on Darwin arm64 with Python 3.12.14, Capstone
5.0.7 and the Rust 1.95.0 toolchain. Use a dedicated target directory.
The default replay only reads the packet. `--record` explicitly replaces
the five generated comparison and metadata files.

```bash
set -eu
p=research/work-items/RE-012-i11360-pair23-B-rpc-dispatch
export CARGO_TARGET_DIR="$PWD/work/i11360-B-build" CARGO_BUILD_JOBS=1 CARGO_PROFILE_DEV_DEBUG=0
cargo +1.95.0 build --locked --offline --manifest-path src/node115-gossip-rpc-request/Cargo.toml --bin gossip-request-probe
cargo +1.95.0 build --locked --offline --manifest-path src/net-utils/Cargo.toml --lib
rustc +1.95.0 --edition=2024 "$p"/wire.rs -L dependency="$CARGO_TARGET_DIR"/debug/deps \
  --extern net_utils="$CARGO_TARGET_DIR"/debug/libnet_utils.rlib -o "$CARGO_TARGET_DIR"/wire
python3 -B "$p"/replay.py "$CARGO_TARGET_DIR"
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
```

## Results and limitations

This resolves selected ingress and rejection semantics for #11360. Connection
establishment, greeting and first successful live-stream application message,
successful Client range collection and delivery, actual quota progression,
reconnect and peer selection, the HTTPS override, and authorized independent
peer testing remain outside the packet. The next bounded question is which
records the range call `0x4dce320` and collector `0x5acca00` return for a
cache containing a skipped consensus round.
