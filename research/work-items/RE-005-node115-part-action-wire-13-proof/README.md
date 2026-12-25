# RE-005 #3912 · Action wire 13 · raw hex boundaries

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Only src/node115-alt-trading-action-serialize/src/hex.rs changes outside this packet.

## Observations

The [serializer comparison](../RE-010-alt-action-serializers/comparison.json)
leaves symbol operands unchecked. Filtering its relocation offsets for the
crate's to_hex_raw and decoding #115 at those offsets gives 240 indirect
calls and 16 loads in 223 records. All address GOT slot 0x64e4d08 with
R_X86_64_RELATIVE addend 0x2eabb50. This count covers that record set only.
The TokenDelegateAction attribution comes from the previous compiler match.
At 0x2408d05..0x2408d1b its stack destination, 42-byte capacity, 20-byte
input and cleared r8d lead to one such call. See static.log for instructions,
actual readelf FDE ranges and destinations.

The 398-byte callee compares rsi against twice rcx plus one. Unsigned
less-or-equal enters the assertion at 0x2eabc84 before any destination
store. Its 47-byte literal is at 0x6408a6. Otherwise it stores 0x7830
(little-endian ASCII 0x), then branches on zero rcx to 0x2eabcbd with
index and length both zero. Panic names follow the [prior binding
record](../RE-002-node115-rust-impl-serde-hex-bindings/references.tsv)
for 0x1680e60 and 0x1680cbf. The first high nibble test comes later
at 0x2eabb77..0x2eabb87. Both digit lookups use lowercase digits at
0x455d40. The verifier checks local jump targets and the two failure
paths. Changing the actual near jbe to jb in memory passes the same
branch destination check but fails the condition check.

## Interpretation and scope

The full capacity requirement applies even when a leading zero nibble
is elided. A three-byte destination for 0x0a with skipping enabled
formerly received 0xa. It must remain untouched. With sufficient room
empty raw input must fail after the prefix. The new Rust tests inspect
the buffer after unwinding and exercise both skip modes for all 256
first bytes. This models store order without assuming node panic recovery.

lib dispatches the tagged enum across payloads, deploy, outcome, user,
validator and vote_global. types and unvalidated supply wrappers.
bytes routes Cloid, H160 and Hash through serialize_raw and U256 through
serialize_uint. Those adapters handle empty or all-zero values separately.
EvmBytes uses const-hex or serialize_bytes and bypasses this helper.
The locked offline graph uses local chrono 0.4.38, const-hex 1.20.0,
serde 1.0.229 and serde_json 1.0.154. No dependency change.
No changed valid Action output established. No whole-call-graph,
compiler identity, vtable, signing or node execution claim. The callee
already has window node115-vendor-2eabb50. No new registration or gate.

## Evidence

Change types: non-ui

Test results: Linux AMD64, rustc 1.95.0, GNU readelf 2.42, pyelftools
0.32, Capstone 5.0.7. Tested source blob 4dd48da9ee1324318bf785a53e9e2f714c057aeb.
The submitted commit contains the tested source and packet. From repository root run

```sh
s=src/node115-alt-trading-action-serialize
p=research/work-items/RE-005-node115-part-action-wire-13-proof
python3 "$p/verify.py" >work/replay13
diff -u "$p/static.log" work/replay13
cargo +1.95.0 test --offline --locked -j2 --manifest-path "$s/Cargo.toml"
(cd "$p" && sha256sum -c MANIFEST.sha256)
make doctor
make verify
```

Proof of change: before.log retains the failing test tail on
19f8801cc3b7e7a1003c35c68c6a5b4f43b4651e with only the new tests appended
and the same cargo command filtered by hex::tests. Two failures became
passes. All 11 crate tests pass.

Runtime logs: before.log, tests.log (test output only), static.log.
All target work was static and offline.
