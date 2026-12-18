RE-006 / 3921: L4 snapshot row and book encoders
================================================

- Component: info-api (12 encoders); the 7 serde helpers they call are upstream crate code
  (component foundation, dependency vendored-crates) and are not first-party credit.
- Target: Linux x86-64 node 115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
- Claim: 19 complete FDEs match outside their relocation fields. All 19 are newly registered
  (5630 B info-api in fp-info-api.json, 3580 B vendored-crates in dep-vendored-crates-06.json).
  No progress gate is requested.

| FDE | Rebuilt function | Owner | Bytes | Raw-equal | Relocation bytes | Other differences |
| --- | --- | --- | ---: | ---: | ---: | ---: |
| 0x22b8590..0x22b86ff | L4 snapshot row serialize: order, or [user, order] (rmp array, 176-byte order with priority) | info-api | 367 | 337 | 32 | 0 |
| 0x22b8700..0x22b8858 | L4 snapshot row serialize: order, or [user, order] (rmp map, 168-byte order) | info-api | 344 | 314 | 32 | 0 |
| 0x22b8860..0x22b89b8 | L4 snapshot row serialize: order, or [user, order] (rmp map, 176-byte order with priority) | info-api | 344 | 314 | 32 | 0 |
| 0x22b89c0..0x22b8c86 | L4 snapshot row serialize: order, or [user, order] (JSON pretty, 168-byte order) | info-api | 710 | 667 | 52 | 0 |
| 0x22b8c90..0x22b8dff | L4 snapshot row serialize: order, or [user, order] (rmp array, 168-byte order) | info-api | 367 | 338 | 32 | 0 |
| 0x22b8e00..0x22b90c6 | L4 snapshot row serialize: order, or [user, order] (JSON pretty, 176-byte order with priority) | info-api | 710 | 667 | 52 | 0 |
| 0x22b90d0..0x22b92b4 | L4 snapshot book serialize: [side, side], or {book_orders, untriggered_orders} (JSON pretty, 168-byte order) | info-api | 484 | 427 | 64 | 0 |
| 0x22b92c0..0x22b94ea | L4 snapshot book serialize: [side, side], or {book_orders, untriggered_orders} (rmp array, 168-byte order) | info-api | 554 | 515 | 44 | 0 |
| 0x22b94f0..0x22b9654 | L4 snapshot book serialize: [side, side], or {book_orders, untriggered_orders} (rmp map, 168-byte order) | info-api | 356 | 316 | 44 | 0 |
| 0x22b9660..0x22b9844 | L4 snapshot book serialize: [side, side], or {book_orders, untriggered_orders} (JSON pretty, 176-byte order with priority) | info-api | 484 | 427 | 64 | 0 |
| 0x22b9850..0x22b99b4 | L4 snapshot book serialize: [side, side], or {book_orders, untriggered_orders} (rmp map, 176-byte order with priority) | info-api | 356 | 316 | 44 | 0 |
| 0x22b99c0..0x22b9bea | L4 snapshot book serialize: [side, side], or {book_orders, untriggered_orders} (rmp array, 176-byte order with priority) | info-api | 554 | 515 | 44 | 0 |
| 0x2270260..0x22703de | rmp_serde Serializer::serialize_newtype_struct: L4 snapshot two-side newtype (rmp array, 176-byte order with priority) | vendored-crates | 382 | 361 | 24 | 0 |
| 0x22703e0..0x227055e | rmp_serde Serializer::serialize_newtype_struct: L4 snapshot two-side newtype (rmp array, 168-byte order) | vendored-crates | 382 | 361 | 24 | 0 |
| 0x22718d0..0x2271a40 | rmp_serde Serializer::serialize_newtype_struct: L4 snapshot two-side newtype (rmp map, 176-byte order with priority) | vendored-crates | 368 | 347 | 24 | 0 |
| 0x2273dc0..0x2273f30 | rmp_serde Serializer::serialize_newtype_struct: L4 snapshot two-side newtype (rmp map, 168-byte order) | vendored-crates | 368 | 347 | 24 | 0 |
| 0x229a790..0x229aa04 | serde_json Serializer::serialize_newtype_struct: L4 snapshot two-side newtype (JSON pretty, 168-byte order) | vendored-crates | 628 | 588 | 48 | 0 |
| 0x229aa10..0x229ac84 | serde_json Serializer::serialize_newtype_struct: L4 snapshot two-side newtype (JSON pretty, 176-byte order with priority) | vendored-crates | 628 | 588 | 48 | 0 |
| 0x255da10..0x255dd48 | serde_core Serializer::collect_seq: array of L4 snapshot rows (JSON pretty, 168-byte order) | vendored-crates | 824 | 769 | 56 | 0 |

Total 9210 B compared, 8514 raw-equal, 784 relocation bytes. Numbers come from verify.py;
offline.log holds the recorded run (a rebuild in an empty directory, 9 negative controls).

Observed
--------

- Bytes: every FDE is equal to the rebuilt function outside the relocation fields. verify.py
  compares each constant a relocation points to (30 of them: key strings and panic locations; for a
  location it compares line, column and the last two path components).
- Calls: each rebuilt symbol is bound to one node address over all 19 functions, and two symbols
  share an address only when their paths are equal. Anchors fix three upstream symbols
  (jemalloc sdallocx GOT slot 0x64df4a0, _Unwind_Resume 0x63f0a50, impl_serde serialize_raw
  0x2630fd0) and the two order encoder families.
- Order types: the copies come in identical-byte pairs, so bytes alone do not tell them apart.
  The node sequences that call the rows step by 0xc8 or 0xd0 bytes (verify.py reads each stride
  multiplication and call). Rows of 0xd0 call 0x23f7170, 0x23f73d0 and 0x23f6ec0. 0x23f6ec0 is
  registered as orderbook PriorityBookOrder, and 0x23f7170 begins by calling 0x25ddf30, an
  encoder of the 0xc8 family. So the wide order wraps the narrow one plus a priority value.
- Encodings: three per order type. The rmp order encoders either start with a map header
  (0x23f73d0, 0x25ddab0: struct as map, the harness uses rmp_serde::to_vec_named) or not
  (0x23f7170, 0x25ddf30: struct as array, harness rmp_serde::to_vec); the third is indented JSON.
- Shape: a row is untagged: the order, or a two-element array of a 20-byte user and the order.
  A book is untagged: an array of two sides, or a map with book_orders and untriggered_orders
  (the key strings are compared constants). This agrees with RE-012-i3929-l4-snapshot-file.
- Owner: the books are called by 0x22513d0, 0x221dc30, 0x2529970 and 0x258ba80; through
  0x2299b30, 0x2299e60, 0x26a5100, 0x26a5890, 0x26a5f70 and 0x26a6650 these lead to the
  registered info-api L4 order producers (0x22b6490, 0x22b6cd0, 0x22b7510, 0x22b7d50).

Inferred or unresolved
----------------------

- Type and field names are stand-ins (l4_types::Row, Snapshot, SideMap, order::Order,
  order::OrderWithPriority); the field types of the orders are chosen for size only, because
  their encoders are other functions and are not claimed here. Which crate defines these types
  in the node is unknown.
- The JSON copy of a book needs the PriorityBookOrder encoder as an out-of-line call; the
  orderbook window at 0x23f6ec0 agrees with this.
- Build settings that are part of the model, from trials during development (their raw output is
  not in offline.log): msgpack and JSON users are separate crates with codegen-units 5 and 2. With
  JSON codegen-units 3 or 4 only 13 of the 19 matched; without the vec![1u64; 9] line in
  json_user no JSON function matched. Filler types in l4_types::others keep the shared serde_json
  and rmp helpers out of line, as they are in the node.

Reproduce
---------

Requires rustc 1.95.0 on Linux x86-64 and the locked crates of the harness (Cargo.lock; serde
1.0.229 is yanked and resolves only through it). No captured code is executed.

    (cd research/work-items/RE-006-i3921-l4-snapshot-serialize && sha256sum -c MANIFEST.sha256)
    python3 research/work-items/RE-006-i3921-l4-snapshot-serialize/verify.py --rebuild --self-test
    python3 -m unittest tests.test_info_api_l4_snapshot_serialize_115 -v

rebuild_match.py is a reusable module: a packet passes its targets, symbol patterns and anchors.
New code is MIT.
