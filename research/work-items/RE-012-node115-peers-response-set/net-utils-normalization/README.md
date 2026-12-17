# RE-005 #3911 · Which rows does a Peers reply return?

Transport, Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Test base `cf33dc5d85fcd344b794b6f4ab36408e9b50d2f4`, following
`1a5d79d59eb9944c2cb3fff22b905a429b63eb5b`. Debug, release and wire
checks repeated at `3cebe9877613afa23591527335e1597254e4691f`.
The [standalone model](../README.md) and runtime admission already
normalize. The tag 1 arm in `src/net-utils/src/gossip.rs` exposed every
wire row to callers before admission. It now returns one whole row per
IPv4 address in octet order. Direct vector decode and encoding keep wire order.

## Static evidence

[Selected raw instructions](static.log) use ELF virtual addresses. FDE
ranges bound inspection. The parent verifier rechecked 20 ranges, 146
instruction facts and four relocations against the digest above.

* At 0x26e5831 a flag above one fails before the scalar call. The vector
  loop at 0x232cebc tests each result for 0x12 and branches to error
  on failure. At 0x2dd29a6 that error bypasses sorting. Only complete
  vectors are eligible, including rows later replaced.
* The [sort and tie analysis](../TIES.md) gives stable octet order
  (long-sort stability remains an inference). The first equal pair at
  0x2dd2ab0 swaps both the first 16 bytes and the trailing eight. The
  later equal branch at 0x2dd2b06 exchanges all three qwords with the
  previous retained slot. Thus the last wire row supplies both fields.
* At 0x2dd2b3d the retained count selects storage. At most 64 routes
  through 0x2dd2b82 to the zero-head buffer with length at +0x18.
  Above 64, 0x2dd2b43 constructs an end pointer at base + 24 times
  retained count. Both start pointers equal base, selecting 0x22c4986
  inside the helper called at 0x23a3813. It recovers the count by
  shifting the byte difference right three then multiplying by the
  inverse of three modulo 2^64.
* Following the second sort, 0x23a389f initializes iterator state 3.
  The bulk builder at 0x1d0e4d0 calls 0x2673500. This iterator buffers
  the next 24-byte row and compares key dwords at 0x26735e5. Equality
  loops with the newer payload via 0x2673570. Inequality saves the next
  flag and emits the prior record. Equal pairs should already be absent
  on this path. End marker 2 at result +0x10 exits the builder loop.
* For a node with fewer than 11 entries, 0x1d0e60b stores the key at
  +0xb8 + 4i, then the scalar and flag at +16i and +16i+8 and increments
  the count passed in RDX. The internal insertion at 0x1d0e784 uses
  the same fields. 0x23a38bd returns the count alongside the root pair.
  The wrapper marks this form with bit 63 at 0x2dd2b6e. The outer
  decoder copies the resulting 32 bytes and stores tag 4 at 0x2e46815.

## Offline replay

Run from the repository root with a fresh output directory. The static
log omits symbol annotations and unselected instructions. No byte masks.

```sh
p=research/work-items/RE-012-node115-peers-response-set
e=$p/net-utils-normalization
b=artifacts/node/115/hl-node
sha256sum "$b"
make index fde-index
python3 -I "$p/verify_target.py" --binary "$b" --outdir work/peers3911
awk '/^FDE / {print $2,$3}' "$e/static.log" | while read -r lo hi; do
    objdump -d -Mintel -w --start-address="$lo" --stop-address="$hi" "$b"
done
export CARGO_TARGET_DIR="$PWD/work/peers3911/target" CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=0 CARGO_BUILD_JOBS=2
m=src/net-utils/Cargo.toml
cargo +stable test --offline --locked --manifest-path "$m" --test peers_response_budget -- --test-threads=1
cargo +stable test --offline --locked --manifest-path "$m" --release --test peers_response_budget -- --test-threads=1
cargo +stable test --offline --locked --manifest-path "$m" --test transport_integration -- gossip_rpc_response_exact_node115_wire_bytes --exact
(cd "$e" && sha256sum -c MANIFEST.sha256)
```

[Offline output](tests.log) retains test results without build chatter or
thread IDs. Cargo and rustc 1.97.1. For `before`, run the updated dedicated
test on the unmodified base decoder (three failures). For `first`, replace
the dedup closure with `peers.dedup_by_key(|peer| peer.ip);` after sorting
(two failures). Both controls used the debug command. All eight pass in
both profiles with replacement. The 416 identical rows now yield one at
the same cursor 2916 and charge 5420. A malformed first or last flag
still fails at its own cursor. The exact-wire test passes separately.

For the extra `corpus` run, temporarily append the following test to
`src/net-utils/tests/peers_response_budget.rs` in a disposable checkout
and run `cargo +stable test --offline --locked --manifest-path "$m" --test peers_response_budget -- frozen_plain_replies --exact --nocapture`.
All 178 plain successes matched the existing oracle, 144 small and 34
large by retained length. This checks payloads only.

```rust
#[test]
fn frozen_plain_replies() {
    let mut counts = [0usize; 2];
    for line in include_str!("../../node115-peers-response-set/tests/corpus.tsv").lines().skip(1) {
        let mut fields = line.split('\t');
        let id = fields.next().unwrap();
        let hex = fields.next().unwrap();
        let expected = fields.next().unwrap();
        if !expected.starts_with("ok;compressed=0;") { continue; }
        let bytes: Vec<_> = (0..hex.len()).step_by(2).map(|i| u8::from_str_radix(&hex[i..i+2],16).unwrap()).collect();
        let n = u32::from_be_bytes(bytes[..4].try_into().unwrap()) as usize;
        let mut dec = DecoderImpl::new(SliceReader::new(&bytes[5..5+n]), standard().with_limit_bytes(10_000));
        let GossipRpcResponse::Peers(rows) = GossipRpcResponse::decode(&mut dec).unwrap() else { panic!("{id}") };
        let values = rows.iter().map(|r| format!("{:08x}:{}:{}", u32::from(r.ip), u8::from(r.is_validator), r.value)).collect::<Vec<_>>().join(",");
        let result = format!(";kept={};charged={};remaining={};stream_rest={};rows={};", rows.len(), dec.bytes_read(), dec.reader().remaining().len(), bytes.len()-5-n, values);
        assert!(expected.contains(&result), "{id}");
        counts[usize::from(rows.len()>64)] += 1;
    }
    println!("plain success cases by retained count (<=64, >64): {counts:?}");
    assert_eq!(counts.iter().sum::<usize>(), 178);
}
```

The Rust result projects both representations into the existing vector.
Native allocation, tree rebalancing, panic paths and ABI equivalence are
unmeasured. No captured code, sockets or progress gates were used. The next
question is how the caller consumes the two returned storage forms.
