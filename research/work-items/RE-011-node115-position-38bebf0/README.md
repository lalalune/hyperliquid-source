# RE-011: node 115 perp position read helper 0x38bebf0, relocation-qualified match

- Component: evm, issue 3918. Target: Linux x86-64 hl-node 115, artifacts/node/115/hl-node,
  SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. Unrebased ELF VAs. Static only.
- Claim: the post-ThinLTO object body of fn position built from harness/ is **relocation-qualified equal**
  to the complete 651-byte FDE at 0x38bebf0: 559/559 non-relocation bytes equal, 567/651 raw-equal,
  92 bytes in 23 relocation fields. Each exact object symbol decodes to one target destination, and the
  16 symbols decode to 16 distinct destinations. One window is registered. No gate changes.
- Not claimed: the callees, the referenced data and the stand-in types. E, UserState, Ch, big and
  users_get are layout stand-ins. Names are descriptive, not recovered.
- Callers: the position precompile entries, see RE-011-i3918-precompile-routing/position-inputs.
  They are not part of this packet.

## Observations, all in offline.log

- 0x38bebf0..0x38bee7b is one .eh_frame FDE of 651 bytes, 147 instructions.
- qualify.py --rebuild builds harness/ with cargo +1.95.0 and -Csave-temps, takes position and its
  relocation records from the post-LTO object, and requires the result to equal object.json.
  tools/byte_progress.py compare on object-body.bin reports relocation_qualified True.
- verify.py --rebuild links the same harness: 651 bytes, 147/147 instructions, the same call order
  and constants, empty normalized shape diff. The linked bytes differ only in call/rip displacements.
- Relocation destinations, decoded from the target fields: three drop-glue calls for the same error type
  go to three different target functions, 0x44e0810, 0x46ec470 and 0x3d57b80. All three are 0x34a-byte
  FDEs of 235 instructions with different bytes: three copies of one drop glue.
  - 0x44e0810: both eager ok_or MissingIndex temporaries, tag 0x156, and the unwind pad of the
    unwrap that reaches unwrap_failed, GOT 0x64df6a0, with the std message string at 0x7d3212.
  - 0x46ec470: the Err drop in the asset check.
  - 0x3d57b80: the drop after the error-to-message call 0x46de430, and the unwind pad of that call.
- 0x46de430 is called directly. big, GOT slot 0x64e7b48, is called through the GOT.
- The lazily initialised default at 0x64fda80 has its Once word at 0x64fdaf8, offset +0x78.

## Inferences

- ThinLTO assembled this body from code in at least three other crates or codegen units, each with its
  own drop-glue copy. harness/ models them as three crates. chlist holds the row lookup with ok_or and
  the unwrapping lookup ch, which derives dex from n itself. assets holds the has-asset check. errors
  holds the From conversion, which calls a crate-private describe. Each crate has a second user of its
  copy, fn discard, so the copy stays out of line, as in the target.
- A crate-private describe is a promoted local after ThinLTO import, so the call is direct.
  An exported describe went through the GOT in scratch builds.
- The default user state is 0x78 bytes, from the Once offset.
- Two source details remove the earlier one-instruction difference, the unmerged Err tag store:
  the Ok value is built in a block that ends the storage of r before returning Ok, and the error is
  converted into a let-bound message before returning Err. The message comes from unwrap_err on an
  Err of UnknownPerpAsset, then into, which puts the tag store before the payload store, as in the
  target. This is a source shape that reproduces the bytes, not recovered source text.

## Negative results

- offline-partial.log: the earlier single-crate harness built 653 bytes with one differing instruction.
- Scratch builds, not reproduced here: before the three-crate split, one drop-glue symbol mapped to
  three target destinations. That is why exact object symbols are compared, and why the test has a
  merged-copy control. A let-bound into alone reordered the tag and payload stores. A lookup taking
  dex computed in the caller changed register allocation.

## Unknowns

- The identity of the three owning crates, of 0x46de430 and of the GOT callee 0x42051d0 behind
  0x64e7b48. The contents of the referenced data: Location 0x648c5f8, vtables 0x648b990,
  0x648c498 and 0x648c4c0, and the LazyLock default.

## Verify

    cd research/work-items/RE-011-node115-position-38bebf0 && sha256sum -c MANIFEST.sha256 && cd ../../..
    python3 -B research/work-items/RE-011-node115-position-38bebf0/qualify.py
    python3 -B research/work-items/RE-011-node115-position-38bebf0/qualify.py --rebuild
    python3 -B research/work-items/RE-011-node115-position-38bebf0/verify.py --rebuild
    python3 -m pytest -q tests/test_evm_position_38bebf0_115.py
