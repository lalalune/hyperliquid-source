RE-001 #115: the Signature reader over a byte string
=====================================================

Issue #3906, lane foundation-p01. Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. The captured node was only read, never executed.

Result
------

**3 new windows, 1,296 bytes (3 x 432). Every byte outside the 4-byte relocation fields is equal (1,164 bytes); 1,171 bytes
are equal without filling any field.** The functions are the derived
`<<Signature as Deserialize>::__Visitor as Visitor>::visit_seq` for
`SeqDeserializer<Copied<Iter<u8>>, rmp_serde::decode::Error>`, at 0x1809460, 0x2f8ddd0 and 0x47e0b10 (the three copies
of the state readers). Each refers to the text `struct Signature with 3 elements` itself. The owner table
(RE-001-node115-function-owners) lists all three as proved `component:foundation` (own type `Signature`). All 12 functions
they call that the build defines have the body of the compiled function, among them
`SeqDeserializer::next_element_seed::<PhantomData<U256>>` at 0x23416c0.

Observations
------------

- #115 calls `next_element_seed` 0x23416c0 (345 bytes) out of line for `r` and `s`, and reads `v` inline. 0x23416c0
  has this one caller. It pads the bytes it read into a zeroed 32-byte buffer at `32 - len` (panic if `len > 32`) and turns
  the four words around with `bswap`: that is `U256::from_big_endian` of impl-serde's `impl_uint_serde!`, inlined.
- The harness of RE-001-node115-foundation-map-drop-visit-seq declares `r` and `s` as a local `U256` wrapper with a
  hand-written `Deserialize` that does the same thing. That build makes the reader 440 bytes (control in offline.log). Its
  `U256::deserialize::<U8Deserializer>` is a global symbol (356 bytes) in another codegen unit, so it is not inlined into
  `next_element_seed`. That leaves `next_element_seed` small, and it is inlined twice into `visit_seq`.

Inference
---------

- With `r` and `s` declared as `primitive_types::U256` (primitive-types 0.12.2 with `impl-serde` 0.4.0, the
  versions vendored in src/node115-risk-outcome-rmp), the reader is 432 bytes and equal outside relocations at all three
  addresses. That is the only change against the copied harness: `harness/l/src/lib.rs` line of `Signature`, the
  dependency in `harness/l/Cargo.toml`, and the vendored paths in `harness/Cargo.toml`. The `Deserialize` code now comes
  from the upstream crate, as the node's does. This supports, without proving, that the node's `Signature` uses
  primitive-types' `U256` for `r` and `s`.

Reproduce
---------

```
bash research/work-items/RE-001-node115-foundation-signature-visit-seq/build.sh work/sig/a 16
bash research/work-items/RE-001-node115-foundation-signature-visit-seq/build.sh work/sig/b 16
python3 -B research/work-items/RE-001-node115-foundation-signature-visit-seq/replay.py work/sig/a work/sig/b
python3 -B research/work-items/RE-001-node115-foundation-signature-visit-seq/replay.py
python3 -B -m unittest tests/test_foundation_signature_visit_seq_115.py
```

`offline.log` holds the raw output of these commands and of the control build. Rust 1.95.0, 16 codegen units.
`replay.py`, `register.py` and `target.py` are those of the map-drop packet, with the shard name and window ids
changed; `starts.txt` holds the three starts.

Limits
------

- Only these three windows are claimed. The other readers in the copied harness are evidence of the earlier packets.
