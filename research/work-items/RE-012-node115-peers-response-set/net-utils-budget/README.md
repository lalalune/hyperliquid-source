# RE-012 · Peers budget in the net-utils response decoder

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `eab23dbdccdd17dfd56e6c80447c571cf26aa565`. Component transport.

The [peer-set model](../README.md) already exercised 416 and 417 rows.
The `node-runtime/src/peer_sync.rs` query path separately decodes a limited
`net_utils::GossipRpcResponse`. Its tag 1 arm used the local size of
`PeerEntry` for the reservation and charged the IPv4 octets again. It accepted
417 complete duplicate rows in 2,923 wire bytes. The decoder now uses
`bincode_fork::wire_compat::gossip_address_vector::Record` (statically sized
at 24 bytes) before projecting into the existing wire-order vector.

## Static observations

[Selected instructions](static.log) use ELF virtual addresses. Request tag
1 selects 10,000 at `0x2b6a7df`. The comparison at `0x2b6a87a` yields zero
for the mode passed via R8D. On this path `0x26ff2f2` initializes the
accumulator to zero before the call at `0x26ff308`. Response tag 1 calls
`0x2dd2980`, which passes `0x26e5710` to `0x232cd90`.

* `0x2cd79d4` and `0x2cd7ad4` charge four and eight for tag and count.
  `0x232cdc5..0x232cde5` checks count times 24 and addition for overflow,
  stores a representable sum, then compares to the inclusive limit.
  `0x232ceac` refunds 24 before each indirect row call.
* `0x26e5725` reads the four-unit NodeIp tag. `0x26e57b6..0x26e57df`
  requires four octets and advances the slice without charging. The flag
  costs one and `0x26e583f` calls the eight-unit scalar reader.
* With nine bytes left, marker 255 leaves the cursor in place. Count and
  scalar pass (2,12) and (5,12) respectively to `0x5822700` via two
  relative relocations. The helper writes error tag 3 and the supplied
  bytes. The fork calls those expected codes U32 and Usize. Using the
  same integer reader for both would erase this distinction.

Thus a fresh Peers reply peaks at 12 + 24n. At 416 the peak is 9,996
and the final charge is 12 + 13n = 5,420. At 417 the stored charge is
10,020 and the first row remains unread. A two-row budget of 59 fails
before reading the bad flag, while 60 exposes it with 41 units charged.
The smaller limits in tests isolate accounting and error order.

## Offline replay

Run from the repository root. Repeat the first test on the base with
only `src/net-utils/tests/peers_response_budget.rs` added for the negative
control. [Test output](tests.log) omits build messages and thread IDs.

```sh
export CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=0 CARGO_BUILD_JOBS=2
m=src/net-utils/Cargo.toml
cargo +1.95.0 test --offline --locked --manifest-path "$m" --test peers_response_budget -- --test-threads=1
cargo +1.95.0 test --offline --locked --manifest-path "$m" --release --test peers_response_budget -- --test-threads=1
cargo +1.95.0 test --offline --locked --manifest-path "$m" --test transport_integration -- gossip_rpc_response_exact_node115_wire_bytes --exact
b=artifacts/node/115/hl-node
sha256sum "$b"
readelf --debug-dump=frames --wide "$b" | grep -E ' FDE .*pc=0+(2b69d20|232cd90|26e5710|2e466b0|2dd2980|26ff210|2cd79c0|2cd7ac0|2cd7bb0|5822700)\.'
readelf -Wr "$b" | grep -E '^0+64e(6c40|7f88)'
p=research/work-items/RE-012-node115-peers-response-set/net-utils-budget
awk '/ FDE / {sub(/^pc=/,"",$NF); split($NF,a,/\.\./); print a[1],a[2]}' "$p/static.log" |
while read -r lo hi; do
    objdump -d -w -Mintel --start-address="0x$lo" --stop-address="0x$hi" "$b"
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The trace retains selected raw instructions and operands, with symbol
annotations omitted. Tests use synthetic payloads. This checks the vector
through its last row, preserving wire order. Native set normalization,
live traffic, allocator behavior and binary equivalence remain outside
this comparison. No captured executable was run.
