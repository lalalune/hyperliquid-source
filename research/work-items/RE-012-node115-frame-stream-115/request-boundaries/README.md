# RE-012 #3911 | Which read survives a fragment boundary?

Transport, Linux x86-64 node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 5c03735e278e53d954361ab5686127631f058399. Static observation and
independent Rust behavior in src/node115-frame-stream/src/lib.rs and tests/requests.rs.

## Evidence and interpretation

See static.log for raw bytes, four enclosing readelf FDEs and direct edges.
ELF VAs use .text file offset VA minus 4096 and .rodata offset VA.
RPC header and body call 0x5ab3a50, while the listener body calls 0x2b698f0
with an inline read. Each state zero entry adds the request through stream
+0x60, counter +0x10. Pending stores 3. The signed jump tables at 0x939fd8
and 0x604b28 both take state 3 past the add to reload saved state. Redirecting
each resume slot to entry zero failed both route checks (2/2).
The addition at 0x5ab5543 or 0x2b7983c consumes the saved count at +0x80.
The next selection at 0x5ab56ed or 0x2b799e9 caps the remaining body at
4,000,000. See also RE-012-node115-frame-read and RE-012-node115-tcp-stream-polls.

Previously 17 partial bytes of an 8,000,003-byte body moved the next end
to 4,000,017, invisible in final payload tests. Now the cumulative requested
wire length retains the first end plus five until completion. An exact
boundary starts the next request even when the supplied slice ends there.
The host maps first feed or EOF to first poll. EOF retains attempted traffic.
No native clock, socket, cancellation, shared counter ABI or reconnect claim.

## Reproduce from repository root

```sh
python3 research/work-items/RE-012-node115-frame-stream-115/request-boundaries/replay.py
set -eo pipefail
rustc +1.95.0 -V; python3 -V; readelf -v |head -1
python3 research/work-items/RE-012-node115-frame-stream-115/verify.py --controls
python3 research/work-items/RE-012-node115-listener-limit-binding/verify.py
for crate in frame-stream listener-prefix; do
for opt in '' --release; do
cargo +1.95.0 test --locked --offline --manifest-path src/node115-$crate/Cargo.toml $opt -- --test-threads=1
done
done
make verify catalogue-check
```

tests.log retains both offline profiles (13 frame and 8 listener tests each),
with checkout prefix removed. Both existing static verifiers passed before
refreshing the listener manifest's live lib.rs hash. No dependency or lock
changes. No compiled identity comparison, masks, relocation closure, runtime
execution or gate requested. Next check which transform outcomes update
the input codec counters.
