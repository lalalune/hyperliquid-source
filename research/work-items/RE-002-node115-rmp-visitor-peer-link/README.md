# RE-002 · Serde visitors from MessagePack callers

[635 complete Rust visitor methods](linked-code.bin) match 71,391 bytes of Linux x86-64 #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. These are Serde core 1.0.229 default methods. The [comparison](linked-comparison.json) distinguishes prior window IDs from the 16 additional non-overlapping ranges.

| Scope at `c1b3613e6` | Exact FDEs | Unlinked equal | Raw equal after | Change to existing bytes |
| --- | ---: | ---: | ---: | ---: |
| Registered | 619 | 57,720 | 69,370 | +11,650 |
| Additional | 16 | 1,717 | 2,021 | — |

The registered group includes 557 JSON wave 13, 52 wave 20 A and ten ThinLTO wave 5 records. All additional ranges fall between the ends and starts of the neighboring registered bodies. No registry changes are included here.

## Independent test

The [numeric study](../RE-002-node115-rmp-primitive-link/) used 914 further external visitor candidates. This test takes their identities and compiler template hashes, then rebuilds every template from locked harnesses in separate target directories. It ignores the five observed destinations from the earlier measurement. The unlinked hash of each of the 889 registered candidates agrees with the original source record.

Clear all 914 candidate bodies from the caller search. The earlier [direct-edge algorithm](../RE-002-node115-serde-visitor-link/) checks instruction boundaries from each other FDE start and groups calls to different visitor methods. Split groups at repeated newtype arms. Choose a reference function by the fixed method priority. Reserve it globally and never predict the same method as its own reference. Use one witness for a method even when more callers exist.

The reference provides the Expected vtable, Display thunk and error constructor. Verify a dynamic pointer to a complete formatter FDE, exact Display instructions and a compiler-qualified rmp-serde constructor. Independently check the Unexpected formatter GOT slot and invalid-type template. Compute all five signed displacements from those targets and each compiler addend. The 635 successes use 188 distinct reference functions across 183 callers. Shifting the targets by eight rejects all 3,175 fields with 3,266 unequal bytes. The final comparisons apply no masks.

The failed prediction at `4d48710` leaves two unequal bytes at offsets 26 and 27 of its 105 bytes. Its complete predicted bytes and evidence are retained. There are also 196 reserved candidates and 82 without a usable group. Their own placements remain open. The caller grouping does not prove the exact application types.

## Offline replay

Follow the [primitive replay](../RE-002-node115-rmp-primitive-link/README.md#offline-replay) through the four MessagePack builds and baseline extraction. Preserve its shell variables and add the original [layout harness](../RE-002-node115-serde-core-visitor-layouts-census/). Use Rust 1.95.0, Python 3.14, Capstone 5.0.7 and pyelftools 0.33. Only compiler objects and the captured file are read.

```sh
packet=$r-rmp-visitor-peer-link
(cd "$packet" && sha256sum -c MANIFEST.sha256)
RUSTFLAGS='-C save-temps' cargo +1.95.0 build -j1 --release --offline --locked \
  --bin hl_node115_serde_vis_w2 --target "$target" --target-dir "$tmp/layouts" \
  --manifest-path "$r-serde-core-visitor-layouts-census/harness/Cargo.toml"
python3 -B "$packet/rebuild.py" "$tmp/target/$target/release/deps" \
  "$tmp/layouts/$target/release/deps" "$tmp/baseline.json"
```

Both independent roots produced the same hashes.

```text
cb8d1ce5716fec6318023fb00e41096161f5d26bfdccdfc10e40355deac760bf  linked-code.bin
0c8919bd2b4647150b4b1b7304214cde184f5eda068a5116c0c229ffb0f8e203  linked-comparison.json
```
