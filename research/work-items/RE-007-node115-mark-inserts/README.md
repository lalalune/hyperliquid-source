# RE-007 Lazy oracle mark inserts

Risk #3916, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
What do the three 489-byte `oracle.rs:433` functions compute, and does Rust
source reproduce them? Addresses are ELF virtual addresses in hex.

| `Entry::or_insert_with` | Dex vector | Equal outside relocations | Callers |
| --- | --- | ---: | --- |
| 2422fe0 | owner +7c0 | 429/429 | 2d3359b, 2d339cd |
| 4da3d30 | owner +7c0 | 429/429 | 5a18f2b, 5a1935d |
| 4da45a0 | owner +1330 | 429/429 | 5a19bdb, 5a1a00d |

The other 60 bytes in each are fifteen relocation fields. [records.json](records.json)
lists the decoded destinations, each checked against the target. Total: 1,467 bytes.

## Observations

* An occupied entry returns its slot without reading the closure.
* A vacant entry divides the asset by 10,000. The quotient selects a
  0x510-byte clearinghouse. Past the end, `clearinghouses.rs:11:29` unwraps
  an error of kind 0x156. That error is built and dropped even on success.
* The asset is read again after the drop. The remainder indexes 96-byte
  rows at clearinghouse +148 and the word at row +20 is inserted.
* Each caller stores three closure words. No body reads the third.

## Source

[asset_mark.rs](../../../src/clearinghouse/src/asset_mark.rs) holds the lookup and
[l1_map.rs](../../../src/node115-base/src/l1_map.rs) the unchanged map. [probe.rs](probe.rs)
keeps the method addressable and gives the map helpers and error glue a
second user. Without one the compiler inlines them.

## Limits

* The unread word's type and the owner types' names are unknown.
* The error enum lists some kinds whose payloads the drop glue at 44e0810
  frees. It omits the nested kinds 0xc0, 0xc1 and 0x160 among others. The
  glue body is not matched, nor are the map helpers or the callers.
* Names are inferred. `l1_map.rs` expects at line 165, the target at
  `entry.rs:64:17`. Location contents are target observations, not matches.
* The map value is compared unsigned by a caller, so the row's signed
  field is converted.

## Reproduce

```sh
python3 research/work-items/RE-007-node115-mark-inserts/verify.py
cargo +1.95.0 test --offline --manifest-path src/clearinghouse/Cargo.toml asset_mark
```

The verifier builds twice with rustc 1.95.0 and rejects six altered inputs
per function, including the other owner layout. No target code is executed.
