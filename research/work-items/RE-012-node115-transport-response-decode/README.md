# RE-012 · Gossip response decode · Issue #3911

Component transport. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `a79d072bf`. All addresses are linked ELF VAs. Does the limited decode
wrapper from the [greeting](../RE-012-node115-transport-limited-decode/README.md)
also give the unregistered 1,568-byte wrapper 0x26ff210, and what does the
response type own?

## Evidence

- Change types: non-ui
- Test results: [Offline log](offline.log) has both rebuild comparisons, five behavior tests and the corruption controls.
- Proof of change: 0x26ff210..0x26ff830 had no registered window. [After placement](placed.hex) 1,568 of 1,568 bytes are equal with no mask. Before placement 1,345 are. Six callee bodies, 590 bytes, match outside their relocation fields.
- Runtime logs: [Static checks](offline.log) and [operands](records.json). No captured code executed.

### The response type

The destructor 0x26b1000 of the decoded value separates three cases.

* Tag 3 is the client block result. Its vector has 16-byte rows. 0x2325ab0
  releases two reference counts per row, so a row is a pair of Arcs. The slow
  paths free allocations of 0x368 and 0x28 bytes.
* Tag 4 is the peer set. Word 1 is a capacity of 24-byte rows. The value
  isize::MIN there selects a tree, released by 0x2470e10.
* Every other tag is the optional status, whose first word is its own tag.

0x26a9c30 tests word 0 for 5 and then releases a DecodeError. The result takes
48 bytes. [The type](src/response.rs) uses the fork's block, attachment and
peer set types. The
[net-utils enum](../../../src/net-utils/src/gossip.rs) is a loopback fixture
with byte vectors. A draft with it and a stub decoder gave 1,540 bytes, because
that destructor cannot unwind and three cleanup pads lose their guards.

### Reconstruction

One build gives both wrappers. The greeting body equals the object registered
for 0x2700010. The profile is unchanged, with 6 driver and 64 dependency
codegen units. In a sweep with a draft driver, 7 and 8 units gave the same sizes.

| Callee | Copies | Bytes |
| --- | --- | ---: |
| Result destructor, gossip response | 0x26a9c30, 0x57d7990 | 56 |
| Result destructor, TCP greeting | 0x26a8c60, 0x57d7770 | 51 |
| Insertion sort of peer rows | 0x26ca410, 0x53ef680 | 188 |

The greeting packet says that its result destructor is not reproduced. This
build does reproduce it. The sort comes from `PeerSet::from_wire` in the fork.

### Placement

* 47 operands come from the sibling wrapper 0x27005e0. [The table](rebuild.py)
  pairs each site and requires the same kind of instruction.
* The scheduler check is the one of 14 clones without a caller elsewhere.
* Two functions load the name `GossipRpcResponse`. 0x2e466b0 has no caller
  outside the compared range. The other does.
* The compiled result destructor has two copies. 0x26a9c30 has no caller
  elsewhere. Its first jump leads to the value destructor 0x26b1000.

### Limits

* Our value destructor is 169 bytes against 165. The target calls the Vec
  destructor, ours the slice destructor.
* The decoder here hands the rest of the slice to the fork's decoder. It
  stands in for 0x2e466b0 and is not compared. Its calendar is a placeholder.
* Both `#[inline(never)]` decoders stand in for a codegen-unit boundary.
* Field names and the tree's key and value types are not established by this
  comparison. Exception metadata is not covered. No component gate changes.

The test forbids reads inside the compared range during prediction. It
changes every operand, tries every other candidate and flips a bit in every
compiler byte of all seven bodies.

## Reproduce

Cached locked dependencies, Rust 1.95.0 (59807616e 2026-04-14), edition 2021
driver, opt-level 3, ThinLTO, checked overflow, tikv-jemallocator 0.6.0 and
Tokio 1.53.1. From the repository root run

```sh
P=research/work-items/RE-012-node115-transport-response-decode
for d in a b; do
  export CARGO_TARGET_DIR="$PWD/work/response-decode-$d"
  RUSTFLAGS=-Csave-temps cargo +1.95.0 build --offline --locked --release --manifest-path "$P/Cargo.toml"
  python3 -B "$P/rebuild.py" --target-dir "$CARGO_TARGET_DIR"
done
cargo +1.95.0 test --offline --locked --manifest-path "$P/Cargo.toml"
python3 -B -m unittest -v tests.test_transport_response_decode_115
(cd "$P" && sha256sum -c MANIFEST.sha256)
```

Next, 0x26fe940, 0x26ff830 and 0x27005e0 are the remaining wrappers of this
template.
