RE-001 #115: the Aqav2TokenInfo reader over a byte string
=========================================================

Issue #3906, lane foundation-p01. Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. The captured node was only read, never executed.

Result
------

**3 new windows, 6,618 bytes (3 x 2,206). Every byte outside the 4-byte relocation fields is equal (6,318 bytes);
6,344 bytes are equal without filling any field.** The functions are the derived
`<<Aqav2TokenInfo as Deserialize>::__Visitor as Visitor>::visit_seq` for
`SeqDeserializer<Copied<Iter<u8>>, rmp_serde::decode::Error>`, at 0x180af90, 0x2f8fd40 and 0x47e2760 (the three copies
of the state readers). Each refers to the text `struct Aqav2TokenInfo with 8 elements` itself. The owner table
(RE-001-node115-function-owners) lists all three as proved `component:assets` (own type `Aqav2TokenInfo`), so the
windows are registered under `assets`, not foundation.

Of the 33 references to functions that the build defines, 31 have the body of the compiled function. The two that do not
are `drop_in_place::<L1Map<Date, Wei>>` as called from 0x180af90 (0x18ab2b0) and from 0x47e2760 (0x487f130): callees,
not part of these windows, and not claimed here.

Observations
------------

- #115 reads the fields `tea` and `erc` through the default `Visitor::visit_u8` of a 20-byte reader (0x2649540, an
  `invalid_type` error), then copies the 20 result bytes one at a time through registers.
- The harness of RE-001-node115-foundation-user-state-visit-seq declares both fields with the alias
  `AlloyAddress = AlloyFixedBytes<20>`. Its reader is 1,551 bytes and matches none of the three (control in offline.log).

Inference
---------

- Declaring `AlloyAddress` as a `#[repr(transparent)]` newtype over `AlloyFixedBytes<20>` whose `#[inline]`
  `deserialize` is `Deserialize::deserialize(d).map(Self)` (the shape of alloy-primitives' `wrap_fixed_bytes!`
  `Address`) makes the reader 2,206 bytes and equal outside relocations at all three addresses. That is the only change
  against the copied harness (`harness/l/src/spot_evm.rs`, lines 9 to 19). This supports, without proving, that the
  node's `Aqav2TokenInfo` declares `tea` and `erc` as alloy `Address`, not as a bare `FixedBytes<20>`. The real
  alloy-primitives crate is not linked into the harness; the version in #115 is not settled (1.5.2, 1.6.1 or 1.7.3).

Reproduce
---------

```
bash research/work-items/RE-001-node115-foundation-aqav2-visit-seq/build.sh $TMPDIR/aq/a 16
bash research/work-items/RE-001-node115-foundation-aqav2-visit-seq/build.sh $TMPDIR/aq/b 16
python3 -B research/work-items/RE-001-node115-foundation-aqav2-visit-seq/replay.py $TMPDIR/aq/a $TMPDIR/aq/b
python3 -B research/work-items/RE-001-node115-foundation-aqav2-visit-seq/replay.py
python3 -B -m unittest tests/test_assets_aqav2_token_info_visit_seq_115.py
```

`offline.log` holds the raw output of these commands and of the control build. Rust 1.95.0, 16 codegen units.
`replay.py`, `register.py`, `control.py` and `target.py` are those of the Signature packet
(RE-001-node115-foundation-signature-visit-seq), with the shard name, window ids and type name changed; `starts.txt`
holds the three starts.

Limits
------

- Only these three windows are claimed. The other readers in the copied harness are evidence of the earlier packets.
