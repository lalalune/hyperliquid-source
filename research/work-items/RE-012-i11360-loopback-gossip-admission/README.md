# RE-012 #11360 loopback gossip RPC admission

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base f6c20f22bdb93895134ffe5738c89cdff6a60d8f. The target was read only.
The local process tests run the Rust reconstruction on Linux loopback.

## Observation and implementation

The earlier RE-012-node115-gossip-rpc-dispatch packet recovered admission
for gossip RPC on port 4002. The local process listener used a separate
16-per-IP pool, an independent range check and a 4,096 byte request limit.
The new replay checks the original 57 bindings and 23 FDE records against
the ELF, then mutates nine individual limit operands in the comparison.
It also retains the original callback and operand controls.

* 0x5a5e392 supplies 16 global and two per IPv4 address. The distinct
  2/2 parent pool at 0x5a5e3b6 remains unused on this offline listener.
  It has no reserved parent. The listener charges the common request
  counter before taking a permit and holds it across decoding and reply.
* The two constructors use 60 seconds. A connection charges one of 1,000
  at 0x5a6000b. The child propagates a 1,000-byte request limit at
  0x5a60f4d. The separate greeting service on port 3999 is unchanged.
* At 0x5a5dc16 only exact 127.0.0.1 passes the localhost comparison.
  No connected client is declared a known peer. The runtime checks
  the peer policy, range ordering, maximum span of 99, then the inclusive
  block quota of 10,000 before reading the bounds. A range beyond the
  retained local heights continues to return the corresponding typed error.

## Checks and remaining differences

The first process run rejected a fifth simultaneous request from one
address in the existing silent-client test. That test still holds four
silent clients open, two on each of two distinct source addresses. The
Linux-only test uses the existing locked socket2 dependency to bind each
source. A separate test requires the third connection from one address to
close before decode, verifies both admitted clients can obtain status,
and rejects block requests from a different 127/8 source.

This integrates the existing RPC policy into the local server. Local blocks
still use engine heights and the existing local payload. There is no claim
of a native Client success reply, authenticated peer membership, gossip
compatibility, native checkpoint parity or live network operation.

```sh
p=research/work-items/RE-012-i11360-loopback-gossip-admission
python3 -B "$p/replay.py" | diff -u "$p/observations.txt" -
cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml --test loopback_processes
cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml
cargo +1.95.0 test --offline --locked --manifest-path src/node-runtime/Cargo.toml
```
