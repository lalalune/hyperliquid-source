# RE-011 · #3917 · Ethereum event ID in the MessagePack buffer

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `5138039666`. One first-party bridge FDE at `0x291f850..0x291fca2`
was still open in the [residual ledger](../RE-001-node115-fde-residual-ledger/residual.tsv).
The new comparison covers 1,106 bytes. All 994 non-relocation bytes match.
All 112 remaining bytes differ in the unlinked build. Identity stays open.

## Observations

Three decoded calls reach this entry at `0x227d36a`, `0x290cfd8` and
`0x291bffd`. The latter two are in the [flat and nested deposit vote writers](../bridge-eth-event-wire-115/path.tsv).
The writer reads a flag at serializer +27 to choose map 0x85 or array 0x95.
It writes b, t, e, i, h in order when named. The three unsigned words
come from +0, +8 and +16, the event byte from +56 and the hash from +24.
Both dispatches use the same six signed offsets at `0x5fd560`.
Tag 4 writes FinalizedValidatorSetUpdate. Tag 5 writes the 32-byte
RequestedValidatorSetUpdateEvent and therefore crosses the fixstr limit.

| Object reference | Count | Verification |
| --- | ---: | --- |
| rmp write_uint | 3 | vendored-crates FDE 0x25e9f10 |
| rmp write_str | 7 | vendored-crates FDE 0x25e8bf0 |
| write_hex | 1 | vendored-crates impl-serde serialize_raw FDE 0x2631270 |
| do_reserve_and_handle | 7 | rust-alloc FDE 0x231e050 |
| event names and i, h | 8 | full object literals equal at pinned .rodata addresses |
| dispatch table | 2 | all six object PC32 addends recover the same instruction starts and event literals |

## Interpretation and limits

The flag and inline vector writes fit rmp-serde's owned Vec writer.
The Rust probe exercises sequence serialization and both 20- and 32-byte
hex inputs to keep a shared slice helper. Its hex implementation models
the nonempty, fixed-width inputs used here. No helper, table or caller
earns new credit. The inferred Rust names, exact original Cargo graph,
other event writers and component denominator remain open.

## Evidence

Change types: non-ui

Test results: Linux x86-64 on the base plus this packet, Rust 1.95.0,
pyelftools 0.33, Capstone 5.0.7. Two clean ThinLTO builds agree. One probe
test covers twelve encodings. All 138 bridge tests passed. Run from the root.

```sh
d=research/work-items/RE-011-i3917-bridge-event-id-buffer
python3 "$d/verify.py"
cargo +1.95.0 test --offline --locked --manifest-path "$d/Cargo.toml"
cargo +1.95.0 test --offline --locked --manifest-path src/bridge/Cargo.toml
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

Proof of change: [records.json](records.json) retains every raw difference
offset and the 28 object RELA bindings. [event.o.bin](event.o.bin) is the
unmodified compiler section. The verifier checks the complete FDE and the
unique registered extent. It rejects one ordinary byte flip, 28 destination
changes including other valid callees, six redirected arms and three changed callers.

Runtime logs: [offline.log](offline.log) includes the before/after overlap
checks and Rust output. Only static reads of the captured node were used.
