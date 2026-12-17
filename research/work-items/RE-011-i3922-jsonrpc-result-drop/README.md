## RE-011 i3922: JsonRpcResult drop 0x174d1d0 (evm-rpc, node 115)

Refs 3922. Clean-room, MIT. No Hyperliquid binary is executed. The harness is first-party Rust.

### Result

One node 115 .eh_frame FDE, **0x174d1d0..0x174d294 (196 B)**, matches a rustc 1.95.0 ThinLTO
rebuild of `drop_in_place::<Result<JsonRpcResult, serde_json::Error>>`, relocation-qualified:
172 raw-equal bytes, 7 relocations (28 B), no non-relocation differences. `verify.py --rebuild`
reproduces the body byte-identically from `harness/`.

| window | size | raw-equal | function | callers |
| --- | ---: | ---: | --- | --- |
| 0x174d1d0..0x174d294 | 196 | 172 | `drop_in_place::<Result<JsonRpcResult, serde_json::Error>>` | 0x1751429, 0x1751447 |

### Identity evidence, and its limits

* **Name.** The only callers are two calls in FDE 0x1751380..0x17514d6. That function tries two
  variants on a buffered `Content`, drops each failed attempt with 0x174d1d0, then passes the
  61-byte message `data did not match any variant of untagged enum JsonRpcResult`
  (0x480c41, `lea rdi` at 0x175144c, `mov esi,0x3d`). So the type is a first-party
  `#[serde(untagged)]` enum `JsonRpcResult`. The variant deserializers reference the field
  names `result` (0x47e529) and `error` (0x47e524).
* **Layout proven by the body.** The bytes fix the layout:
  * the outer `Result` uses niche 0x8000000000000001 for `Err(serde_json::Error)`;
  * the box holds 0x28 B, i.e. `ErrorCode` plus line and column;
  * the `Io(_)` arm calls the io::Error drop 0x174df60, and the `Message(Box<str>)` arm frees inline;
  * niche 0x8000000000000000 is a variant with no drop glue;
  * the remaining variant holds a `String` at +0 and an `Option<serde_json::Value>` at +0x18,
    with None = 0x8000000000000005 and a tail jump to the Value drop 0x174e3c0.

  The harness models that variant as
  `JsonRpcError { code: i64, message: String, data: Option<Value> }`. The caller moves 0x68 B
  on success, which fits the extra `i64`.
* **Not proven.** The payload of the `result` variant is drop-free, so these bytes cannot tell its
  type. The harness uses `alloy_primitives::B256` because the `result` field deserializer
  0x16fd8b0 accepts a hex string, bytes or a sequence of exactly 0x20 bytes, as offline.log shows.
  That is an inference. Any drop-free payload of at most 0x58 B gives the same drop. The field
  names `code`, `message` and `data` are not proven either. Only their types and offsets are.

### Why the extra users exist

`variants.py` shows that the matching body depends on which callees stay outlined:

| variant | result |
| --- | --- |
| `final`, the committed harness | 196 B, qualified |
| `no_io_user` | 366 B: the io::Error drop is inlined |
| `no_value_users` | 529 B |
| `no_extra_users` | 705 B |

The extra drop users `u_value`, `u_pair`, `u_vec` and `u_io` only change inlining. They are not
claims about first-party code.

### Already registered, or not claimed

* **0x174df60**, `drop_in_place::<std::io::error::repr_bitpacked::Repr>` at 206 B, is already
  registered as `node115-w20-unattributed-a-174df60`. It is not credited here.
* **0x174e3c0** is **not matched**. It is the 417 B copy of `drop_in_place::<serde_json::Value>` in this CGU.
  * The panic `Location` records 0x640a5c0 and 0x640a5d8 in the target binary name
    `z_vendor/hashbrown-0.15.2/src/raw/mod.rs:169:43` and `:2489:9`.
  * With indexmap 2.7.1 and hashbrown 0.15.2 the harness copy is 385 B.
  * With indexmap 2.14.2 and hashbrown 0.17.2, in `harness/alt/indexmap_2_14_2`, it is 417 B but
    only 164 B are raw-equal.

  The target keeps the `buckets + Group::WIDTH` overflow guard and a zero-size dealloc skip that
  these builds fold away. This is a negative result, recorded in offline.log.

### Files

* `harness/` holds Cargo.toml, Cargo.lock and src/main.rs. The pins are serde 1.0.229,
  serde_json 1.0.154 with preserve_order, indexmap 2.7.1, hashbrown 0.15.2, alloy-primitives
  1.6.1 and tikv-jemallocator 0.6.0.
* `verify.py` modes:
  * default: a self-test of the binary SHA, body SHAs, relocation qualification, callers, the
    message string, a flipped-byte negative and an unmasked negative;
  * `--rebuild`: rebuild and byte-compare;
  * `--write`: regenerate records.json and bodies.bin.
* `variants.py` runs the inlining and version variants. `panic_locations.py` decodes panic
  Location records.
* `records.json`, `bodies.bin`, `offline.log` with the raw commands and outputs behind every
  number above, and `MANIFEST.sha256`.
