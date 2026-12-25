# RE-001-i11390-p03-json-bucket-drop: `drop_in_place::<Bucket<String, serde_json::Value>>` at 0x2314c40 matches outside relocations

Issue #11390 (rust-core lane p03). Target node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Result (from `offline.log`)

One window, `0x2314c40..0x2314d61`, 289 bytes, 257 raw-equal. It was registered before as node115-harness-rematch-06-2314c40
("core::ptr::drop_in_place, type not identified: 7 of 8 references agree"); this commit replaces that row with the
source-built window of the identified type (component foundation, dependency
vendored-crates). It is a complete #115 `.eh_frame` FDE equal to the rebuilt body outside the 4-byte relocation
fields; `packet.py --verify` checks each field destination and rejects 257 one-bit changes; a fresh rebuild gives the
same body. The two rel32 callers include `0x22fd3d0`, registered as the `Vec<Bucket<String, Value>>` drop.

## Observed, inferred, open

Observed: the key string at +0 is freed, then the value at +0x18 is matched on its niche-encoded tag (capacity word
xor `i64::MIN`, default 5): tags 0..2 need nothing, 3 frees a string, 4 drops 0x48-byte elements with `0x2309610` and
frees `cap * 0x48`, 5 tail-calls `0x22fb7c0`.

Inferred: this is the indexmap 2.7.1 `Bucket<String, serde_json::Value>` of serde_json 1.0.154 with `preserve_order`
(Null, Bool, Number, String, Array, Object). The type arguments are the real published types, not stand-ins.
`0x2309610` is registered as the `serde_json::Value` drop. `0x22fb7c0` is registered with an `IndexMap<u64, ...>` stand-in
label; here it is reached as the `IndexMapCore<String, Value>` drop (205 bytes in #115, 252 in this build). That label
is not changed by this packet.

## Build

The harness bin `bk` keeps the `Value`, `Vec<Value>` and `Map<String, Value>` drops; `common.rs` is copied from
`RE-002-node115-rust-core-p02-state-drops` (jemalloc allocator, serde_json and indexmap from the offline registry
cache). Rust 1.95.0, release profile (`opt-level = 3`, `lto = "thin"`, `overflow-checks = true`, `codegen-units = 2`),
`-Csave-temps`. The richer p02 `fallible` bin gives a 194-byte body at every profile (array loop out of line), which is
why this bin is small. Relocation fields are decoded from #115 and checked against the names in the object.

```
sh research/work-items/RE-001-i11390-p03-json-bucket-drop/rebuild.sh NEW_TARGET_DIR
python3 tools/run_tests.py --only tests/test_i11390_p03_json_bucket_drop_115.py
```
