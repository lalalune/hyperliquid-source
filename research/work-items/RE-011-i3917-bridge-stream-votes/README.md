# RE-011 #3917 · Bridge2 MessagePack quorum payloads

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 8e5c836fd4. Two previously uncompared .text FDEs at ELF virtual addresses.

| Bridge2 field | Extent | Key at object offset 8 | Raw equal bytes | Verified RELA fields |
| --- | --- | --- | ---: | ---: |
| eth_id_to_deposit_votes | 0x29205f0..0x2920722 | user | 270/306 | 9 |
| withdrawal_signatures | 0x2922950..0x2922a82 | destination | 270/306 | 9 |

## Observations

The collectors at 0x221e1c0 and 0x223d050 reach two different quorum
writers at 0x28a2830 and 0x28a1040. Their Q payload calls at 0x28a294f
and 0x28a115f reach the entries above. [records.json](records.json)
pins both paths from the Bridge2 state writer and two additional callers.
The collectors also have separate [owned buffer branches](../RE-011-i3917-bridge-buffered-votes/).

Both writers read the map flag at serializer offset 11. The map keys
are four bytes at 0x459fa4 or eleven at 0x5fe6d3, followed by three
bytes at 0x5fe6de (usd). The withdrawal caller's UserUsd registry label
does not describe that first key. Both take 20 address bytes at +8
and an unsigned amount at +0. The address uses a 42-byte buffer.

## Comparison and limits

The probe instantiates the [existing independent Rust types](../RE-011-i3917-bridge-buffered-votes/lib.rs)
with rmp-serde 1.3.0 and rmp 0.8.14. A borrowed Vec writer produced
600 and 615 bytes with rmp 0.8.15. The FallibleWriter path via
to_vec_named produced both 306-byte bodies with either rmp version.
This identifies a matching instantiation. Original source spelling and
crate versions remain unknown.

The two object sections are unlinked. All 540 bytes outside the 18
four-byte operands match. Each object has two PC32 literal references,
six PLT32 calls to registered rmp helpers and a GOTPCREL call through
0x64e4d08 to the registered impl-serde hex helper at 0x2eabb50.
The verifier checks exact helper entries and hashes. The helpers are
dependencies and their object implementations are outside the claim.
Neither body is raw-equal. No gate change. The corresponding pretty
JSON writers are a separate comparison.

## Evidence

Change types: non-ui

Test results: Rust 1.95.0, Linux x86-64, release ThinLTO, 16 codegen units,
overflow checks enabled. Two clean builds agree. Two probe tests check
both formats, address padding and marker boundaries. 138 bridge tests
and two closure tests passed.

Proof of change: Zero prior overlaps and one exact registration per FDE
afterward. The verifier rejects 35 body, binding and call-site changes,
three corrupted keys and a redirected GOT slot.

Runtime logs: [offline.log](offline.log) records both runs and the tests.
The captured node was only read statically.

```sh
d=research/work-items/RE-011-i3917-bridge-stream-votes
python3 "$d/verify.py"
cargo +1.95.0 test --offline --locked --manifest-path "$d/Cargo.toml"
cargo +1.95.0 test --offline --locked --manifest-path src/bridge/Cargo.toml
python3 -m unittest tests.test_bridge_closure_115 -v
(cd "$d" && sha256sum -c MANIFEST.sha256)
```
