# RE-005 #3911 | Which failed TCP reads charge inbound traffic?

Transport, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Test base `907cf246b55486e17f55df293389e76c09c96106`.
Rechecked the default suite on `f82a63b7c1738f283d84d3b7a581e2b09cd6cec5`
with no intervening changes in net-utils or this packet. The earlier
[stream comparison](../../RE-012-node115-tcp-stream-polls/README.md)
left synchronous accounting at completed frames. This change applies the
inbound request boundary to `FramedTcpStream::recv_bytes` in
`src/net-utils/src/tcp.rs`. The async implementation already charges requests.

## Observations

[target.log](target.log) contains selected ELF VAs and bytes from the
[frame poll](../README.md) and inner poll, plus the FDE index entries,
dispatch words and two relocations. FDEs delimit inspection only.

* The header at 0x5ab4a24 supplies five at operation offset +0x10.
  The call at 0x5ab4a42 precedes the big-endian conversion and unsigned
  limit check at 0x5ab4bfe. Equality enters the body path.
* Starting with cursor zero, 0x5ab56ed skips an empty remainder and
  0x5ab56fa..0x5ab5709 selects min(remaining, 4,000,000). The stream
  and span length at object +0x98/+0xa8 move through +0x118/+0x128,
  stack +0x1a0/+0x1b0 and stack +0x130/+0x140. Two 0xb8-byte memcpy
  calls via 0x64df508 carry that +0x70/+0x80 pair from stack +0xc0
  via stack +0x200 to object +0x170. Thus 0x5ab53f8 passes the same
  layout at +0x1e0. Failure at 0x5ab5539 leaves before cursor advance.
  The marker-one decode call via 0x64e7790 follows collection.
* Table 0x939fd8 plus signed offsets at indices 0 and 3 (0x5179a9a
  and 0x5179ac5) selects 0x5ab3a72 and 0x5ab3a9d respectively.
  Initial entry adds the requested u64 through stream +0x60 at
  0x5ab3a80 before I/O at 0x5ab3ac4. Partial progress loops to
  0x5ab3ab0. Suspension saves state 3. Both bypass the add.
  No progress references `early eof` and leaves the charge intact.

## Evidence

The synchronous adapter therefore records before each exact read. Its
peer and aggregate counters share the request amount. The original
unmetered API uses the same frame path. Tests compare payloads or errors
against a Cursor and check both inbound counters and untouched outbound
state. Only synthetic loopback pairs on 127.0.0.1 were used.

[negative.log](negative.log) ran the new test alone on the base implementation
(SHA-256 `228e75a94672ff451200d9a6818eca5098f5f45b9cd1290145db832654e1a590`).
One success control passed. Four failures reported zero instead of five
(short header or rejection), 4,000,005 (one byte received of 4,000,001
declared, tail never requested) or seven (invalid compressed body).
[offline.log](offline.log) records the source and lock hashes and the
same five tests passing twice, one codec control and five async controls.
Logs retain test output from Cargo's Running line, omitting compilation
and dependency warnings. No Rust 1.95.0 run on this host.

## Reproduce from repository root

Use the existing `make index fde-index` outputs. Inspect the full ranges
below or select the instruction addresses in target.log. Trailing blanks
were stripped. Run the first Cargo command with only the new test on the
base, then all four with the patch.

```sh
set -e
B=artifacts/node/115/hl-node
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $B" | sha256sum -c -
objdump --version | head -1
grep -E '^0x5ab(3a50|4390)' work/index/node-115-fde.tsv
readelf -Wr "$B" | grep -E '064df508 |064e7790 '
objdump -s --start-address=0x939fd8 --stop-address=0x939fe8 "$B"
objdump -s --start-address=0x94d48e --stop-address=0x94d497 "$B"
objdump -d -Mintel -w --start-address=0x5ab3a50 --stop-address=0x5ab5b4d "$B"
CARGO_TARGET_DIR=work/re005/target cargo +stable test --locked --offline --manifest-path src/net-utils/Cargo.toml --test tcp_receive_traffic
CARGO_TARGET_DIR=work/re005/target cargo +stable test --locked --offline --manifest-path src/net-utils/Cargo.toml --test tcp_receive_traffic --features tcp-client,tcp-reports
CARGO_TARGET_DIR=work/re005/target cargo +stable test --locked --offline --manifest-path src/net-utils/Cargo.toml --test transport_integration tcp_compression_policy_and_5byte_frame_codec -- --exact
CARGO_TARGET_DIR=work/re005/target cargo +stable test --locked --offline --manifest-path src/net-utils/Cargo.toml --test tcp_polls --features tcp-client,tcp-reports -- early_eof_and_cancellation_retain_the_request suspended_header_preserves_progress_and_charges_only_once prefix_admission_and_lz4_accounting_are_separate truncated_payload_stops_after_the_first_requested_chunk body_expiry_restarts_after_the_first_four_million_bytes
```

## Limits

This maps a native async decision to a synchronous adapter. The per-IP
aggregation is local to that adapter. Target endpoint layout, counter
wrap and atomicity are outside this check. No captured execution, public
traffic, binary comparison, masks or gate change. Outbound synchronous
traffic still counts completed frames. Next trace the charge before a
failed write across a combined header and body chunk.
