# RE-002 i3929 p12: alloy Bloom and B64 pretty-JSON writers (8 windows match outside relocations)

Linux x86-64 node 115, artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. Issue 11389 (vendored crates, part p12).

## Observations

- Eight complete .eh_frame functions encode a fixed byte array as a 0x-prefixed hex string and write it,
  quoted, straight into a Vec<u8> through serde_json's format_escaped_str_contents (0x25bf330 and its copies).
  Four take 256 bytes (328 B each: 0x298c1c0, 0x3d3fb40, 0x4e2e5c0, 0x4e2eb60) and four take 8 bytes
  (464 B each: 0x298aa60, 0x3d40e80, 0x4e2d620, 0x4e2f020). The SSSE3 path calls const-hex encode_ssse3 (0x2a31790 and copies).
- Each 256-byte writer is called once, from a function that writes the key logsBloom: the alloy Header
  serializers 0x22db3b0, 0x432a7f0, 0x5ae03e0 (through serialize_field 0x2338b20, 0x43ca900, 0x5b67600; their
  keys run parentHash ... receiptsRoot, logsBloom, difficulty ... blockAccessList) and the 55-byte entry
  writer 0x5b67d80 (through serialize_entry 0x509b720).
- Each 8-byte writer is called once, from a function that writes the key nonce: the 201-byte
  serialize_fields 0x2339550, 0x43cac20, 0x5b67280 and, for 0x4e2f020, serialize_entry 0x5075c30
  (called by the 55-byte entry writer 0x5b66310).

## Result

src/main.rs is the harness of RE-002-i3929-p12-aqav2-record-json (pretty JSON over a BTreeMap of records,
serde_json 1.0.154 from the repository's vendored source) with one added field, hd: Vec<alloy_consensus::Header>
(alloy-consensus 2.1.1, alloy-primitives 1.6.1, const-hex 1.14.0; versions in Cargo.lock). Built with Rust
1.95.0, ThinLTO, codegen-units 16 and -Cllvm-args=-import-instr-limit=400, its two
FixedBytes<N>::serialize bodies equal all eight node functions outside the relocation fields
(3,168 B, 2,954 raw-equal). Every direct call lands on the start of a node function of the expected
kind (census.json lists them).

Controls in offline.log (this crate rebuilt): with 4, 6, 8 or 12 codegen units, and with import limits 100, 600 and 1000 at 8 units,
the 256-byte body still matches but the 8-byte writer is not emitted at 464 B: const-hex's Buffer<8>::format_inner
stays outlined (173 B serializer plus a 309 B helper).

## Attribution

Upstream code: alloy-primitives' Serialize impl for FixedBytes<N> instantiated for serde_json. Registered under
component foundation with dependency vendored-crates; no first-party credit. The harness writer is a pretty
one; the bodies do not depend on the formatter, so these windows alone do not establish the node's formatter
(the Header serializers that call them use PrettyFormatter helpers such as 0x298c400).

## Not established

The harness's other records are a layout company from the aqav2 packet; that they reproduce the node's
codegen-unit layout is a property of this build, not a claim about the node's own setting.

## Replay (repository root, Linux x86-64, Rust 1.95.0, Python 3 with capstone and pyelftools)

    p=research/work-items/RE-002-i3929-p12-alloy-bloom-json
    (cd $p && sha256sum -c MANIFEST.sha256)
    T=$(mktemp -d)
    (cd $p && CARGO_TARGET_DIR=$T CARGO_INCREMENTAL=0 RUSTFLAGS="-Csave-temps -Cllvm-args=-import-instr-limit=400" cargo +1.95.0 build --release --offline --locked)
    python3 $p/record.py --check $T
    python3 $p/record.py --verify --rebuild $T
    python3 tools/run_tests.py --only tests/test_p12_alloy_bloom_json_115.py
