# RE-010 · serde_json pretty writer for a struct of fields "t" (u32) and "n" (u64)

Issue #3912, dependency `vendored-crates`. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. The node was only read, never executed.

## Result

[crate/src/main.rs](crate/src/main.rs) derives `Serialize` for

    struct V { t: u32 /* skipped when 0 */, n: u64 /* skipped when 0 */ }

and writes it with `serde_json::to_vec_pretty` (serde 1.0.229, serde_json 1.0.154, itoa 1.0.11, rustc 1.95.0,
thin LTO, 16 codegen units). The one compiled 713-byte `V::serialize` is equal outside relocation fields to three
#115 functions: 0x2415a10, 0x3c29820 and 0x4d93750 (2,139 bytes, 45 relocation fields; [offline.log](offline.log)).
The three node copies call different instances of the two field writers, so this packet reuses one compiled body for
copies with different callees.

13 of the 15 relocation destinations per window are shown equal by content (memcpy, RawVec reserve, the key strings
"t" and "n", panic paths). The other 2 per window, the out-of-line `SerializeMap::serialize_entry` calls for
"t" (0x25b0940, 0x46576f0, 0x5069810) and "n" (0x2590810, 0x4648c20, 0x507d670), have other code in this build and
are recorded as unproven in [records.json](records.json).

## Observations, inferences, unknowns

- Observed: field loads `[rdi+8]` (u32) and `[rdi]` (u64), the test `n != 0 || t != 0` before the brace, one-byte
  key strings at 0x5ed339 ("t") and 0x5ed492 ("n") in the first copy, and the pretty indent loop.
- Observed: the callers are the pretty `collect_seq` writers 0x2551c80 and the functions holding the call sites
  0x4634f8d and 0x504d3fd. 0x2551c80 is registered by RE-002-i3929-json-collect-seq-p10 with stand-in element `W<3>`.
- Inferred: u32 and u64 are layout stand-ins. Any 4-byte and 8-byte field tested against zero (for example
  `Option<NonZeroU32>` and `Option<NonZeroU64>` with `is_none`) should give the same code; not tried. More fields that
  are never serialized may exist.
- Unknown: the owning type and component. The windows are attributed like their callers (foundation, vendored-crates).

## Reproduce

    python3 verify.py           compare committed bodies and records with the node
    python3 verify.py --build   rebuild the crate (cargo +1.95.0, --locked) and require the same bodies
