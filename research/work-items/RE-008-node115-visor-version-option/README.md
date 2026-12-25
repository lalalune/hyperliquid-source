RE-008 - node #115 optional 20-byte version hash reader (3 functions)
=====================================================================

- Component: foundation, dependency vendored-crates (rmp-serde generic), found from the vendored-crates lead list of
  issue 11389. The callers are the PublisherVisorVersionReport readers registered by
  [RE-008-alt-epoch-records](../RE-008-alt-epoch-records/).
- Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. The captured binary is never executed.
- Sources: rustc 1.95.0 (59807616e 2026-04-14), rmp-serde 1.3.0, serde 1.0.229 from the offline cargo registry
  (harness/Cargo.lock). [harness/](harness/) is the RE-008-alt-epoch-records harness with one change in
  `l/src/small.rs`: the version field of the report stand-in (`SeenVersion` there) is `Option<VisorHash>`, where
  `VisorHash` is a new stand-in wrapper whose reader is `H160::deserialize(d).map(VisorHash)`.
- Claim status: observation for bytes and callees; inference for the source shape. Partial, no gate change.

Registered (1,281 bytes)
------------------------

| Address | Bytes | any_inner called | Caller (twice) |
|---|---|---|---|
| 0x17ba660 | 427 | 0x1a03ff0 | 0x1b6c300 |
| 0x2f3e680 | 427 | 0x32e36c0 | 0x3101700 |
| 0x4793900 | 427 | 0x4981a70 | 0x4b6a360 |

Observations
------------

- `<&mut rmp_serde::Deserializer<ReadRefReader<[u8]>> as Deserializer>::deserialize_option` with serde
  `OptionVisitor`: it peeks the marker (cached at +0x20 and +0x21 of the reader), returns `Ok(None)` for nil (0xc0),
  the static EOF error when the slice is empty, and otherwise calls `any_inner` with a 24-byte visitor that holds a
  pointer to a zeroed 20-byte buffer and the length 20 (the hex-or-bytes visitor of the harness H160 reader).
- On success the 20 bytes are stored at +2 of the result, behind the Ok tag 9 and the Some byte.
- Each copy is called twice by one `PublisherVisorVersionReport` visitor (sequence and map paths).

Inference and unknowns
----------------------

The node `T` in `Option<T>` is one wrapper level above the 20-byte reader: the reader of the harness H160 itself gives a
smaller frame and one copy less, and a derived newtype struct goes through `deserialize_newtype_struct` and is much
larger. The name of the wrapper and of the hash type in the node source are unknown; the stand-in only fixes the shape.

Relocations are in [records.json](records.json): 6 fields, 3 equal, 3 calls to the registered `any_inner` windows at
the destinations.

Controls
--------

`packet.py --check` rejects one-bit changes outside the relocation fields and one-byte shifts. `controls.sh` rebuilds the
harness with another type for the field; sizes in [offline.log](offline.log): as committed 427 bytes,
the harness H160 directly 389 bytes, the derived newtype struct Address 552 bytes.

Reproduce
---------

    bash research/work-items/RE-008-node115-visor-version-option/build.sh OUT
    python3 -B research/work-items/RE-008-node115-visor-version-option/tools/packet.py research/work-items/RE-008-node115-visor-version-option --rebuild --objects OUT/objects
    python3 -B research/work-items/RE-008-node115-visor-version-option/tools/packet.py research/work-items/RE-008-node115-visor-version-option --check
    bash research/work-items/RE-008-node115-visor-version-option/controls.sh SCRATCH

tools/ is copied unchanged from RE-006-node115-book-user-pretty, which copied it from RE-006-node115-book-user-writers.
