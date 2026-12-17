RE-001-i3925-vaults-btreeset-collect-seq (node 115, issue 3925)
==============================================================

Result: 6 node #115 .text FDEs (4,206 B) **match** a rustc 1.95.0 ThinLTO rebuild of rmp-serde 1.3.0
`<&mut Serializer<Vec<u8>, StructMapConfig<DefaultConfig>> as Serializer>::collect_seq` over a
`BTreeSet<H160>` (primitive-types 0.12.2), relocation-qualified with 0 non-relocation byte differences
(312 relocation bytes masked; 13 relocation fields per copy).

Attribution: this is **dependency code** (published-crate generics). The windows are registered as
`foundation` / `vendored-crates:rmp-serde` in `research/byte-windows/dep-vendored-crates-06.json`, **not** as
vaults first-party credit. They are in the #3925 lane because two rel32 callers sit inside registered vaults
windows (0x293cba8 in `node115-i3925-vaults-vault-field-relationship-vec-293c870`, 0x4e0e8c8 in
`node115-i3925-vaults-vault-field-relationship-vec-4e0e590`): the vault relationship child-address set.

| FDE | size | twin group |
| --- | ---: | --- |
| 0x2219b40 | 701 | A |
| 0x2228ba0 | 701 | A |
| 0x2236530 | 701 | A |
| 0x527bfb0 | 701 | B |
| 0x527eaf0 | 701 | B |
| 0x52808c0 | 701 | B |

Observations (verify.py, offline.log)
- The committed body (bodies.bin) is masked-equal at exactly these 6 FDEs in .text and nowhere else.
- Within each twin group all 13 relocation destinations (calls, GOT slots, the panic Location in .data.rel.ro)
  are equal, so the twins reference the same callees and data (rule h).
- Callee checks: `btree::map::Iter::next` (534 B) and `MaybeUnknownLengthCompound::end` (298 B) rebuilt bodies
  are masked-equal at the target destinations. `rmp::encode::write_array_len` (291 B) differs by one
  equivalent instruction pair (`setae al; or al,0xdc` vs target `setb al; xor al,0xdd`); the `write_str`
  destination in the target is a 650-B FDE vs the rebuilt 532 B. These callees are **not** claimed.
- Negative control (control.py, logged): the same harness without the root-module `ser_unknown()` user
  rebuilds a 701-B collect_seq with 123 non-relocation differing bytes: the depth/config loads
  (`[r14+0x18]`, `[r14+0x1a]`, `[r14+0x1c]`) sit above the malloc call instead of after it.

Inferences
- Mechanism of the control difference: LLVM ArgumentPromotion of the internal
  `UnknownLengthCompound::from(&Serializer)` (shown with `-print-changed`, see the offline.log excerpts). A second
  user in another CGU gives `from` hidden (non-internal) linkage, so it is inlined without promotion, as in
  the target. This suggests the target instance of `from` was referenced from more than one CGU; which code
  did that is unknown.
- The 650-B target `write_str` (fixstr 0xa0|len, str8/16/32 markers 0xd9/0xda/0xdb, memcpy, 8 calls to
  0x231e050) is rmp `write_str<Vec<u8>>` with the Vec reserve paths inlined; not proven.

Unknowns / not claimed
- The `&mut Vec<u8>` writer copies 0x2250100 and 0x52a50f0 (701 B, config at +8) still differ by 123 B with this
  harness; adding a `&mut` user changes post-link inlining (1174/1204-B bodies). See offline.log.
- The other callers (0x2768f57, 0x276fa3a, 0x229912f, ...) are not attributed by this packet.

Reproduce: `python3 research/work-items/RE-001-i3925-vaults-btreeset-collect-seq/verify.py` (committed bodies,
no compiler), `--rebuild` (cargo +1.95.0, --locked), `control.py` (negative control), `register.py` (idempotent).
