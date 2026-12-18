# RE-002 #11390 · One node #115 drop-glue window matched to a qualified sibling

Linux x86-64 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Component `foundation`; dependency
`rust-core`. The analysis is static and offline; the captured node was not executed.

**Bounded question.** Can the still-unqualified compiled candidate for one complete drop-glue FDE be replaced by the
already registered body of an equal qualified sibling, without claiming to identify its generic type argument?

**Result.** Yes for `node115-i3929-hse2-36cfb00` only. The complete target FDE is
`0x36cfb00..0x36cfb80` (128 bytes, virtual addresses in the ELF). Its qualified sibling is
`0x3d842a0..0x3d84320`. The sibling body equals the target in all 120 bytes outside two four-byte relocation
fields. The old candidate matched only 114 of those 120 bytes; its six differing offsets were
`[28, 50, 51, 74, 78, 97]`. The two independent reconstructions each match 120 bytes directly.

## Integration with #3906

Main already qualified this FDE under `node115-dgs-36cfb00` using the
[128-byte row stand-in](../RE-002-node115-drop-glue-standins/README.md).
Its compiler body hash and both relocations agree with the separately built
sibling. The active registration and layout attribution stay in place.
This replay restores the superseded candidate under `prior_candidate`
and checks both functions for the pointer load at +32 and tail jump at
+114. Both use the release slot `0x64df4a0` resolving to `0x635de30`.
No window or byte is added to coverage.

## Binary observations

- New source: `research/work-items/RE-002-node115-alloc-p03-row-layouts/bodies.bin`, binary offset `42276`, length
  `128`, body SHA-256 `b35c14a39415f47a3522661e7aaf1bd1dcb122a88653c78aea8e24d6695b0554`.
- Target body SHA-256: `99f51945e781bf0d4d8f00c12964daea43e631508daaf0079ab3164ab47e6c96`.
- Replaced body SHA-256: `9544e503a34fa32e44daeb6969cadd659dc88afe032bc509e8edbec53fd7e698`; its original
  evidence is `research/work-items/RE-002-i3929-harness-same-extent-wave2/census.json` and remains under
  `prior_candidate` in the registry.
- At old-source offsets `+0x1c`, `+0x32`, `+0x33`, `+0x4a`, `+0x4e`, and `+0x61`, the respective byte changes to
  the replacement/target are `08→30`, `c4→ec`, `40→80`, `02→03`, `80→40`, and `06→07`.
- Exactly two masks are required: `{offset: 32, width: 4, kind: 9, addend: -4}` and
  `{offset: 114, width: 4, kind: 9, addend: -4}`. Both are GOTPCREL references whose target and sibling destinations
  resolve to the deallocation GOT slot `0x64df4a0` (2 of 2 destinations equal). GNU objdump on Linux confirmed the
  target and sibling instructions agree outside these address fields.
- The source body also independently qualifies at sibling `0x3d842a0`. The verifier rechecks both placements, both
  complete FDEs, source and target hashes, raw/literal byte counts, and relocation destinations.

The selected Rust source body was rebuilt with rustc 1.95.0 in its original evidence packet. This packet reuses those
committed bytes and their existing registry pin; it does not introduce a new source reconstruction or a new build
claim. Linux replay uses Python 3 and the repository's static ELF/FDE/comparison helpers.

## Meaning, controls, and limits

`core::ptr::drop_in_place` is the generic function identity inherited from the truncated old candidate label. The
concrete dropped type is **not identified**. The old candidate is preserved rather than deleted. The focused unit test
recomputes its six differences and rejects a moved relocation, a removed relocation, changed FDE end, changed equal-
destination count, changed source offset, and changed raw-equal count.

This is one compiled-body replacement, not semantic proof of caller ownership or of the dropped type. Helper and
call-target closure, referenced data, vtables, layouts, and exception tables remain unchecked. No runtime behavior,
component completion, full node build, or whole-ELF equivalence is claimed, and no progress gate changes.

## Replay

```sh
python3 research/work-items/RE-002-node115-i11390-drop-sibling/census.py
python3 -m unittest tests/test_i11390_drop_sibling_115.py -v
```

Raw Linux output: [offline.log](offline.log). Packet hashes: [MANIFEST.sha256](MANIFEST.sha256).
Next step: identify the concrete drop type and validate its callers, data references, and exception metadata.
