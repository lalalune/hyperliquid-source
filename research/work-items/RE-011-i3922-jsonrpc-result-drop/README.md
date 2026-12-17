## RE-011 i3922: JsonRpcResult drop 0x174d1d0 and its Value drop 0x174e3c0 (evm-rpc, node 115)

Refs 3922. Clean-room, MIT. No Hyperliquid binary is executed. The harness is first-party Rust.

### Result

Two node 115 .eh_frame FDEs, **613 B**, match a rustc 1.95.0 ThinLTO rebuild, relocation-qualified:
537 raw-equal bytes, 20 relocations (80 B), no non-relocation differences. `verify.py --rebuild`
reproduces both bodies byte-identically from `harness/`.

| window | size | raw-equal | function | callers |
| --- | ---: | ---: | --- | --- |
| 0x174d1d0..0x174d294 | 196 | 172 | `drop_in_place::<Result<JsonRpcResult, serde_json::Error>>` | 0x1751429, 0x1751447 |
| 0x174e3c0..0x174e561 | 417 | 365 | `drop_in_place::<serde_json::Value>`, copy in this CGU | tail jmp 0x174d254; write forwarder 0x17485b8, 0x17486cc, 0x174897b, 0x1748a76, 0x174af66, 0x174b013, 0x174bcf9; 0x174daf7, 0x174db56 |

The 0x174d1d0 body and its offset 0 in `bodies.bin` are unchanged from the first version of this
packet. 0x174e3c0 is appended after it.

### Identity evidence, and its limits

* **Name.** The only callers of 0x174d1d0 are two calls in FDE 0x1751380..0x17514d6. That function
  tries two variants on a buffered `Content`, drops each failed attempt with 0x174d1d0, then passes
  the 61-byte message `data did not match any variant of untagged enum JsonRpcResult`
  (0x480c41, `lea rdi` at 0x175144c, `mov esi,0x3d`). So the type is a first-party
  `#[serde(untagged)]` enum `JsonRpcResult`. The variant deserializers reference the field
  names `result` (0x47e529) and `error` (0x47e524).
* **Layout proven by the body.** The bytes of 0x174d1d0 fix the layout:
  * the outer `Result` uses niche 0x8000000000000001 for `Err(serde_json::Error)`;
  * the box holds 0x28 B, i.e. `ErrorCode` plus line and column;
  * the `Io(_)` arm calls the io::Error drop 0x174df60, and the `Message(Box<str>)` arm frees inline;
  * niche 0x8000000000000000 is a variant with no drop glue;
  * the remaining variant holds a `String` at +0 and an `Option<serde_json::Value>` at +0x18,
    with None = 0x8000000000000005 and a tail jump to the Value drop 0x174e3c0.

  The harness models that variant as `JsonRpcError { code: i64, message: String, data: Option<Value> }`.
* **Value drop.** 0x174e3c0 is serde_json `Value` with preserve_order: 0x48-byte values, an
  `IndexMap` with 0x68-byte buckets and a hashbrown table. The panic `Location` records it uses,
  0x640a5c0 and 0x640a5d8, name `z_vendor/hashbrown-0.15.2/src/raw/mod.rs:169:43` and `:2489:9`.
* **Not proven.**
  * The payload of the `result` variant is drop-free, so these bytes cannot tell its type. The
    harness uses `alloy_primitives::B256` because the `result` field deserializer 0x16fd8b0
    accepts a hex string, bytes or a sequence of exactly 0x20 bytes, as offline.log shows.
  * The dependency pins are one configuration that reproduces the bytes. Only hashbrown 0.15.2 is
    named by the binary itself. The table below shows the nearby configurations that do not
    reproduce 0x174e3c0.

### Variants (offline.log)

| variant | change | 0x174d1d0 | 0x174e3c0 |
| --- | --- | --- | --- |
| `final` | committed harness: indexmap 2.10.0, hashbrown 0.15.2 with `inline-more` and `allocator-api2`, allocator-api2 0.2.18 | qualified | qualified |
| `no_io_user` | drop the io::Error drop user | 366 B | qualified |
| `no_value_users` | drop the Value drop users | 561 B | ambiguous |
| `no_extra_users` | drop all extra users | 737 B | ambiguous |
| `indexmap_2_7_1` | the first version of this packet: indexmap 2.7.1, hashbrown without extra features | qualified | 385 B |
| `indexmap_2_14_2` | indexmap 2.14.2, hashbrown 0.17.2 | qualified | 417 B, 164 raw-equal, not qualified |
| `allocator_api2_0_2_21` | allocator-api2 0.2.21 | qualified | 529 B |

The extra drop users `u_value`, `u_pair`, `u_vec` and `u_io` only change inlining. They are not
claims about first-party code.

### Already registered, or not claimed

* **0x174df60**, `drop_in_place::<std::io::error::repr_bitpacked::Repr>` at 206 B, is already
  registered as `node115-w20-unattributed-a-174df60`. It is not credited here.
* The final build also gives relocation-qualified bodies for two more FDEs outside this lane.
  Their callers are not in the evm-rpc clusters, so this packet does not register them:
  * **0x1726490**: 417 B, a third copy of the Value drop. Its callers are 0x1726f13 and 0x172df73.
  * **0x1717e60**: 308 B, `drop_in_place::<IndexMap<String, Value>>`. Its callers are 0x171a144 and 0x171a805.

### Files

* `harness/` holds Cargo.toml, Cargo.lock and src/main.rs. The pins are serde 1.0.229,
  serde_json 1.0.154 with preserve_order, indexmap 2.10.0, hashbrown 0.15.2, allocator-api2
  0.2.18, alloy-primitives 1.6.1 and tikv-jemallocator 0.6.0.
* `harness/alt/` holds the variant manifests.
* `verify.py` modes:
  * default: a self-test of the binary SHA, body SHAs, relocation qualification, callers, the
    message string, a flipped-byte negative and an unmasked negative;
  * `--rebuild`: rebuild and byte-compare;
  * `--write`: regenerate records.json and bodies.bin.
* `variants.py` runs the variants and the unclaimed report. `panic_locations.py` decodes panic
  Location records.
* `records.json`, `bodies.bin`, `offline.log` with the raw commands and outputs behind every
  number above, and `MANIFEST.sha256`.
