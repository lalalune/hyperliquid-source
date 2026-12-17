# RE-011 #3917 · Bridge2 withdrawal signature keys

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Probe based on the independent [address encoder](../RE-011-i3917-bridge-buffered-votes/lib.rs)
and [quorum comparison](../RE-011-i3917-bridge-stream-votes/) at 0fa0d898d5.
Two previously unregistered .text FDEs. Addresses are ELF virtual addresses.

| Writer | Extent | Fixed bytes equal | RELA fields | Plain u64 control |
| --- | --- | ---: | ---: | ---: |
| FallibleWriter | 0x2920cd0..0x2920dff | 267/267 | 9 | 306 vs 303 |
| Vec | 0x2920e00..0x292100a | 490/490 | 8 | 534 vs 522 |

## Observations

In the Bridge2 state writer 0x291e600, the call at 0x291e8e5 reaches
the withdrawal_signatures field writer. It references the 21-byte
field name at 0x5fe856 and jumps to 0x28a8ea0, which calls 0x223d050.
Two calls in that collector identify the keys. The first reaches
0x2296c30, which calls 0x2920cd0 at 0x2296d04. The second reaches
0x2299450, which tail jumps to 0x2920e00 at 0x2299532.

The first body writes keys u and n from 0x5fec77 and 0x5fe81b.
The second writes immediate bytes 0x75 and 0x6e. Both take 20 address
bytes at +8 through the exact GOT entry 0x64e4d08 to 0x2eabb50. Both
load the unsigned integer at +0 after the optional second key write.
These are key writers. The [Q payloads](../RE-011-i3917-bridge-stream-votes/)
on the same path use destination and usd.

## Interpretation and limits

The probe models the integer as a nonce newtype. Replacing it with
a plain u64 moves the load before the key and changes both extents.
The wire encoding alone cannot distinguish the two Rust declarations.
This evidence supports the chosen layout and scheduling, without
establishing the original source spelling, separate nonce storage or
all uses of the writers.

Each unlinked object has zero differences outside the indicated
four-byte RELA fields. [records.json](records.json) preserves all
68 raw differences and the exact literal, direct call and GOT bindings.
The verifier checks dependency entries against registered hashes.
No raw-equal bodies, placed operands, helper credit or milestone change.
The surrounding sequence collector remains a separate comparison.

## Evidence

Change types: non-ui

Test results: Linux x86-64, Rust 1.95.0, overflow checks enabled,
release optimization 3, 16 codegen units. Two clean builds agree.
A third build sets plain_nonce for the extent controls. Two tests
cover offsets, named and compact encodings in both writer modes
and unsigned boundaries up to u64::MAX.

Proof of change: Zero prior overlaps and one registration per FDE.
The verifier rejects two altered keys, a wrong GOT helper, seven
shifted call or jump destinations, two opcode changes and all 17
redirected operands.

Runtime logs: [offline.log](offline.log) records the before and after
checks. No captured executable was run.

```sh
d=research/work-items/RE-011-i3917-bridge-withdrawal-key
python3 "$d/verify.py"
cargo +1.95.0 test --offline --locked --manifest-path "$d/Cargo.toml"
cargo +1.95.0 test --offline --locked --manifest-path src/bridge/Cargo.toml
python3 -m unittest tests.test_bridge_closure_115 -v
(cd "$d" && sha256sum -c MANIFEST.sha256)
```
